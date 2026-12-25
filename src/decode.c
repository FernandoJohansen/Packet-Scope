#include "decode.h"

#include <string.h>

#include "bytes.h"

enum {
    ETHERNET_HEADER_LEN = 14,
    SLL_HEADER_LEN = 16,
    SLL2_HEADER_LEN = 20,
    VLAN_TAG_LEN = 4,
    ARP_HEADER_LEN = 8,
    ARP_ADDRESSES_LEN = 2 * (MAC_LEN + IPV4_LEN),
    IPV4_MIN_HEADER_LEN = 20,
    IPV6_HEADER_LEN = 40,
    TCP_MIN_HEADER_LEN = 20,
    UDP_HEADER_LEN = 8,
    ICMP_HEADER_LEN = 8,
    ICMPV6_HEADER_LEN = 4,
    ICMP_ECHO_BODY_LEN = 4,
};

enum {
    ETHERTYPE_IPV4 = 0x0800,
    ETHERTYPE_ARP = 0x0806,
    ETHERTYPE_VLAN_8021Q = 0x8100,
    ETHERTYPE_VLAN_8021AD = 0x88A8,
    ETHERTYPE_IPV6 = 0x86DD,
};

enum ipv6_extension {
    EXT_HOP_BY_HOP = 0,
    EXT_ROUTING = 43,
    EXT_FRAGMENT = 44,
    EXT_AUTHENTICATION = 51,
    EXT_DESTINATION = 60,
    EXT_MOBILITY = 135,
};

enum {
    ICMP_ECHO_REPLY = 0,
    ICMP_ECHO_REQUEST = 8,
    ICMPV6_ECHO_REQUEST = 128,
    ICMPV6_ECHO_REPLY = 129,
};

/* The bytes a layer may use. `ends_at_capture` tells what set the end: the
 * capture itself, or a length declared by an outer header. Running out of bytes
 * means "truncated" in the first case and "malformed" in the second. */
struct view {
    const uint8_t *data;
    size_t len;
    bool ends_at_capture;
};

static enum decode_status shortage(const struct view *v)
{
    return v->ends_at_capture ? DECODE_TRUNCATED : DECODE_MALFORMED;
}

/* Consumes n bytes, or returns NULL without consuming anything. */
static const uint8_t *take(struct view *v, size_t n)
{
    if (v->len < n)
        return NULL;
    const uint8_t *start = v->data;
    v->data += n;
    v->len -= n;
    return start;
}

/* Applies a declared length. This is what keeps Ethernet padding out of the
 * payload. A declared length never extends the view past the captured bytes. */
static enum decode_status limit(struct view *v, size_t declared)
{
    if (v->len < declared)
        return shortage(v);
    v->len = declared;
    v->ends_at_capture = false;
    return DECODE_OK;
}

static void mark(struct packet *pkt, enum layer layer, enum decode_status status)
{
    if (status > pkt->status) {
        pkt->status = status;
        pkt->error_layer = layer;
    }
}

static struct ip_addr make_addr(uint8_t version, const uint8_t *bytes)
{
    struct ip_addr addr = {.version = version};
    memcpy(addr.bytes, bytes, version == 4 ? IPV4_LEN : IPV6_LEN);
    return addr;
}

static void decode_tcp(struct packet *pkt, struct view *v)
{
    const uint8_t *h = take(v, TCP_MIN_HEADER_LEN);
    if (h == NULL) {
        mark(pkt, LAYER_TCP, shortage(v));
        return;
    }
    size_t header_len = (size_t)(h[12] >> 4) * 4;
    if (header_len < TCP_MIN_HEADER_LEN) {
        mark(pkt, LAYER_TCP, DECODE_MALFORMED);
        return;
    }
    if (take(v, header_len - TCP_MIN_HEADER_LEN) == NULL) {
        mark(pkt, LAYER_TCP, shortage(v));
        if (!v->ends_at_capture)
            return;
        v->len = 0; /* only options are left: they are not payload */
    }
    pkt->transport = LAYER_TCP;
    pkt->src_port = read_be16(h);
    pkt->dst_port = read_be16(h + 2);
    pkt->l4.tcp = (struct tcp_info){
        .seq = read_be32(h + 4),
        .ack = read_be32(h + 8),
        .flags = h[13],
        .window = read_be16(h + 14),
    };
}

static void decode_udp(struct packet *pkt, struct view *v)
{
    const uint8_t *h = take(v, UDP_HEADER_LEN);
    if (h == NULL) {
        mark(pkt, LAYER_UDP, shortage(v));
        return;
    }
    size_t declared = read_be16(h + 4);
    if (declared < UDP_HEADER_LEN) {
        mark(pkt, LAYER_UDP, DECODE_MALFORMED);
        return;
    }
    enum decode_status fits = limit(v, declared - UDP_HEADER_LEN);
    /* In a first fragment the length covers the whole datagram, so it is
     * expected to go past the end of this packet. */
    if (fits == DECODE_MALFORMED && !pkt->ip.more_fragments) {
        mark(pkt, LAYER_UDP, DECODE_MALFORMED);
        return;
    }
    if (fits == DECODE_TRUNCATED)
        mark(pkt, LAYER_UDP, DECODE_TRUNCATED);
    pkt->transport = LAYER_UDP;
    pkt->src_port = read_be16(h);
    pkt->dst_port = read_be16(h + 2);
}

static void decode_icmp(struct packet *pkt, struct view *v)
{
    const uint8_t *h = take(v, ICMP_HEADER_LEN);
    if (h == NULL) {
        mark(pkt, LAYER_ICMP, shortage(v));
        return;
    }
    pkt->transport = LAYER_ICMP;
    pkt->l4.icmp = (struct icmp_info){
        .type = h[0],
        .code = h[1],
        .is_echo = h[0] == ICMP_ECHO_REQUEST || h[0] == ICMP_ECHO_REPLY,
        .id = read_be16(h + 4),
        .seq = read_be16(h + 6),
    };
}

static void decode_icmpv6(struct packet *pkt, struct view *v)
{
    const uint8_t *h = take(v, ICMPV6_HEADER_LEN);
    if (h == NULL) {
        mark(pkt, LAYER_ICMPV6, shortage(v));
        return;
    }
    struct icmp_info icmp = {.type = h[0], .code = h[1]};
    if (h[0] == ICMPV6_ECHO_REQUEST || h[0] == ICMPV6_ECHO_REPLY) {
        const uint8_t *body = take(v, ICMP_ECHO_BODY_LEN);
        if (body == NULL) {
            mark(pkt, LAYER_ICMPV6, shortage(v));
            return;
        }
        icmp.is_echo = true;
        icmp.id = read_be16(body);
        icmp.seq = read_be16(body + 2);
    }
    pkt->transport = LAYER_ICMPV6;
    pkt->l4.icmp = icmp;
}

static void decode_transport(struct packet *pkt, struct view *v)
{
    /* Only the first fragment carries the transport header. In the others these
     * bytes are user data, and reading ports from them would be a lie. */
    if (pkt->ip.fragment_offset != 0)
        return;

    switch (pkt->ip.protocol) {
    case IP_PROTO_TCP:
        decode_tcp(pkt, v);
        break;
    case IP_PROTO_UDP:
        decode_udp(pkt, v);
        break;
    case IP_PROTO_ICMP:
        if (pkt->network == LAYER_IPV4)
            decode_icmp(pkt, v);
        break;
    case IP_PROTO_ICMPV6:
        if (pkt->network == LAYER_IPV6)
            decode_icmpv6(pkt, v);
        break;
    default:
        break;
    }
}

static void decode_ipv4(struct packet *pkt, struct view *v)
{
    struct view whole = *v; /* total length counts from the start of the header */
    const uint8_t *h = take(&whole, IPV4_MIN_HEADER_LEN);
    if (h == NULL) {
        mark(pkt, LAYER_IPV4, shortage(v));
        return;
    }
    size_t header_len = (size_t)(h[0] & 0x0F) * 4;
    size_t total_len = read_be16(h + 2);
    if (h[0] >> 4 != 4 || header_len < IPV4_MIN_HEADER_LEN || total_len < header_len) {
        mark(pkt, LAYER_IPV4, DECODE_MALFORMED);
        return;
    }
    mark(pkt, LAYER_IPV4, limit(v, total_len));

    uint16_t fragment = read_be16(h + 6);
    pkt->network = LAYER_IPV4;
    pkt->ip = (struct ip_info){
        .src = make_addr(4, h + 12),
        .dst = make_addr(4, h + 16),
        .ttl = h[8],
        .protocol = h[9],
        .more_fragments = (fragment & 0x2000) != 0,
        .fragment_offset = (uint16_t)((fragment & 0x1FFF) * 8),
        .fragment_id = read_be16(h + 4),
    };
    if (take(v, header_len) == NULL) { /* options cut by the capture */
        v->len = 0;
        return;
    }
    decode_transport(pkt, v);
}

static bool is_ipv6_extension(uint8_t next_header)
{
    switch (next_header) {
    case EXT_HOP_BY_HOP:
    case EXT_ROUTING:
    case EXT_FRAGMENT:
    case EXT_AUTHENTICATION:
    case EXT_DESTINATION:
    case EXT_MOBILITY:
        return true;
    default:
        return false;
    }
}

/* Consumes one extension header and updates pkt->ip.protocol to what follows. */
static enum decode_status skip_ipv6_extension(struct packet *pkt, struct view *v)
{
    const uint8_t *h = take(v, 8); /* every extension is at least 8 bytes long */
    if (h == NULL)
        return shortage(v);

    size_t rest = (size_t)h[1] * 8;
    if (pkt->ip.protocol == EXT_FRAGMENT) {
        uint16_t field = read_be16(h + 2);
        pkt->ip.fragment_offset = (uint16_t)(field & 0xFFF8);
        pkt->ip.more_fragments = (field & 1) != 0;
        pkt->ip.fragment_id = read_be32(h + 4);
        rest = 0; /* fixed size: the second byte is reserved */
    } else if (pkt->ip.protocol == EXT_AUTHENTICATION) {
        if (h[1] == 0) /* counts 32-bit words minus 2, and the minimum is 3 words */
            return DECODE_MALFORMED;
        rest = ((size_t)h[1] + 2) * 4 - 8;
    }
    if (take(v, rest) == NULL)
        return shortage(v);
    pkt->ip.protocol = h[0];
    return DECODE_OK;
}

/* Returns false when the chain cannot be followed up to the transport header. */
static bool skip_ipv6_extensions(struct packet *pkt, struct view *v)
{
    for (int i = 0; is_ipv6_extension(pkt->ip.protocol); i++) {
        if (pkt->ip.fragment_offset != 0)
            return true; /* the rest of the chain is in the first fragment */
        enum decode_status status =
            i < DECODE_MAX_IPV6_EXTENSIONS ? skip_ipv6_extension(pkt, v) : DECODE_MALFORMED;
        if (status != DECODE_OK) {
            mark(pkt, LAYER_IPV6, status);
            v->len = 0;
            return false;
        }
    }
    return true;
}

static void decode_ipv6(struct packet *pkt, struct view *v)
{
    const uint8_t *h = take(v, IPV6_HEADER_LEN);
    if (h == NULL) {
        mark(pkt, LAYER_IPV6, shortage(v));
        return;
    }
    if (h[0] >> 4 != 6) {
        mark(pkt, LAYER_IPV6, DECODE_MALFORMED);
        return;
    }
    mark(pkt, LAYER_IPV6, limit(v, read_be16(h + 4)));
    pkt->network = LAYER_IPV6;
    pkt->ip = (struct ip_info){
        .src = make_addr(6, h + 8),
        .dst = make_addr(6, h + 24),
        .ttl = h[7],
        .protocol = h[6],
    };
    if (skip_ipv6_extensions(pkt, v))
        decode_transport(pkt, v);
}

static void decode_arp(struct packet *pkt, struct view *v)
{
    const uint8_t *h = take(v, ARP_HEADER_LEN);
    if (h == NULL) {
        mark(pkt, LAYER_ARP, shortage(v));
        return;
    }
    bool ethernet_ipv4 = read_be16(h) == 1 && read_be16(h + 2) == ETHERTYPE_IPV4 &&
                         h[4] == MAC_LEN && h[5] == IPV4_LEN;
    struct arp_info arp = {.operation = read_be16(h + 6)};
    if (ethernet_ipv4) {
        const uint8_t *a = take(v, ARP_ADDRESSES_LEN);
        if (a == NULL) {
            mark(pkt, LAYER_ARP, shortage(v));
            return;
        }
        arp.has_addresses = true;
        memcpy(arp.sender_mac, a, MAC_LEN);
        arp.sender_ip = make_addr(4, a + 6);
        memcpy(arp.target_mac, a + 10, MAC_LEN);
        arp.target_ip = make_addr(4, a + 16);
    }
    pkt->network = LAYER_ARP;
    pkt->arp = arp;
    v->len = 0; /* ARP carries no payload: what is left is padding */
}

/* Replaces *ethertype by the one inside the tags. Returns false on error. */
static bool skip_vlan_tags(struct packet *pkt, struct view *v, uint16_t *ethertype)
{
    while (*ethertype == ETHERTYPE_VLAN_8021Q || *ethertype == ETHERTYPE_VLAN_8021AD) {
        if (pkt->vlan_count == DECODE_MAX_VLAN_TAGS) {
            mark(pkt, LAYER_VLAN, DECODE_MALFORMED);
            return false;
        }
        const uint8_t *tag = take(v, VLAN_TAG_LEN);
        if (tag == NULL) {
            mark(pkt, LAYER_VLAN, shortage(v));
            return false;
        }
        pkt->vlan_ids[pkt->vlan_count++] = read_be16(tag) & 0x0FFF;
        *ethertype = read_be16(tag + 2);
    }
    return true;
}

static void decode_ethertype(struct packet *pkt, struct view *v, uint16_t ethertype)
{
    if (!skip_vlan_tags(pkt, v, &ethertype))
        return;
    pkt->has_ethertype = true;
    pkt->ethertype = ethertype;
    switch (ethertype) {
    case ETHERTYPE_IPV4:
        decode_ipv4(pkt, v);
        break;
    case ETHERTYPE_IPV6:
        decode_ipv6(pkt, v);
        break;
    case ETHERTYPE_ARP:
        decode_arp(pkt, v);
        break;
    default:
        break;
    }
}

static void decode_ethernet(struct packet *pkt, struct view *v)
{
    const uint8_t *h = take(v, ETHERNET_HEADER_LEN);
    if (h == NULL) {
        mark(pkt, LAYER_LINK, shortage(v));
        return;
    }
    pkt->has_mac = true;
    memcpy(pkt->dst_mac, h, MAC_LEN);
    memcpy(pkt->src_mac, h + MAC_LEN, MAC_LEN);
    decode_ethertype(pkt, v, read_be16(h + 12));
}

static void decode_cooked(struct packet *pkt, struct view *v, size_t header_len, size_t type_offset)
{
    const uint8_t *h = take(v, header_len);
    if (h == NULL) {
        mark(pkt, LAYER_LINK, shortage(v));
        return;
    }
    decode_ethertype(pkt, v, read_be16(h + type_offset));
}

static void decode_raw_ip(struct packet *pkt, struct view *v)
{
    if (v->len == 0) {
        mark(pkt, LAYER_LINK, shortage(v));
        return;
    }
    switch (v->data[0] >> 4) {
    case 4:
        decode_ipv4(pkt, v);
        break;
    case 6:
        decode_ipv6(pkt, v);
        break;
    default:
        mark(pkt, LAYER_LINK, DECODE_MALFORMED);
        break;
    }
}

enum decode_status decode_packet(enum link_type link, const uint8_t *data, size_t caplen,
                                 struct packet *out)
{
    struct view v = {.data = data, .len = caplen, .ends_at_capture = true};
    memset(out, 0, sizeof *out);

    switch (link) {
    case LINK_ETHERNET:
        decode_ethernet(out, &v);
        break;
    case LINK_SLL:
        decode_cooked(out, &v, SLL_HEADER_LEN, 14);
        break;
    case LINK_SLL2:
        decode_cooked(out, &v, SLL2_HEADER_LEN, 0);
        break;
    case LINK_RAW_IP:
        decode_raw_ip(out, &v);
        break;
    }
    out->payload = v.data;
    out->payload_len = v.len;
    return out->status;
}

const char *layer_name(enum layer layer)
{
    static const char *const names[] = {
        [LAYER_NONE] = "none",     [LAYER_LINK] = "link", [LAYER_VLAN] = "vlan",
        [LAYER_ARP] = "arp",       [LAYER_IPV4] = "ipv4", [LAYER_IPV6] = "ipv6",
        [LAYER_TCP] = "tcp",       [LAYER_UDP] = "udp",   [LAYER_ICMP] = "icmp",
        [LAYER_ICMPV6] = "icmpv6",
    };
    return names[layer];
}
