#include "output.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <string.h>
#include <time.h>

#define TIME_TEXT_LEN 64
#define FLAGS_TEXT_LEN 9 /* 8 flags and the terminator */

static bool is_printable(uint8_t byte)
{
    return byte >= 0x20 && byte <= 0x7E;
}

void output_escaped(FILE *out, const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (bytes[i] == '\\')
            fputs("\\\\", out);
        else if (is_printable(bytes[i]))
            fputc(bytes[i], out);
        else
            fprintf(out, "\\x%02x", bytes[i]);
    }
}

void output_json_string(FILE *out, const uint8_t *bytes, size_t len)
{
    fputc('"', out);
    for (size_t i = 0; i < len; i++) {
        if (bytes[i] == '"' || bytes[i] == '\\')
            fprintf(out, "\\%c", bytes[i]);
        else if (is_printable(bytes[i]))
            fputc(bytes[i], out);
        else
            fprintf(out, "\\u%04x", bytes[i]);
    }
    fputc('"', out);
}

/* Even interface names are escaped: a container can choose the name of its own. */
void output_interface(FILE *out, const struct capture_interface *interface)
{
    output_escaped(out, (const uint8_t *)interface->name, strlen(interface->name));
    if (interface->up)
        fputs(" [up]", out);
    if (interface->loopback)
        fputs(" [loopback]", out);
    if (interface->description != NULL) {
        fputs("  ", out);
        output_escaped(out, (const uint8_t *)interface->description,
                       strlen(interface->description));
    }
    fputc('\n', out);
}

/* UTC, so that the output does not depend on the machine that runs it. */
static void format_time(int64_t ts_us, char text[TIME_TEXT_LEN])
{
    time_t seconds = (time_t)(ts_us / 1000000);
    int micros = (int)(ts_us % 1000000);
    struct tm tm;
    char date[TIME_TEXT_LEN / 2];
    if (gmtime_r(&seconds, &tm) == NULL ||
        strftime(date, sizeof date, "%Y-%m-%dT%H:%M:%S", &tm) == 0)
        snprintf(date, sizeof date, "%" PRId64, ts_us / 1000000);
    snprintf(text, TIME_TEXT_LEN, "%s.%06dZ", date, micros);
}

static void print_addr(FILE *out, const struct ip_addr *addr)
{
    char text[INET6_ADDRSTRLEN] = "?";
    inet_ntop(addr->version == 4 ? AF_INET : AF_INET6, addr->bytes, text, sizeof text);
    fputs(text, out);
}

static void print_endpoint(FILE *out, const struct ip_addr *addr, uint16_t port)
{
    bool brackets = addr->version == 6; /* otherwise the port blends into the address */
    if (brackets)
        fputc('[', out);
    print_addr(out, addr);
    if (brackets)
        fputc(']', out);
    fprintf(out, ":%u", port);
}

static void print_mac(FILE *out, const uint8_t mac[MAC_LEN])
{
    fprintf(out, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static const char *status_name(enum decode_status status)
{
    switch (status) {
    case DECODE_TRUNCATED:
        return "truncated";
    case DECODE_MALFORMED:
        return "malformed";
    default:
        return "ok";
    }
}

/* Same letters as tcpdump, so the notation is already familiar. */
static void format_tcp_flags(uint8_t flags, char text[FLAGS_TEXT_LEN])
{
    static const char letters[] = "FSRP.UEW";
    size_t n = 0;
    for (unsigned bit = 0; bit < 8; bit++) {
        if (flags & (1U << bit))
            text[n++] = letters[bit];
    }
    text[n] = '\0';
}

static bool has_ports(const struct packet *pkt)
{
    return pkt->transport == LAYER_TCP || pkt->transport == LAYER_UDP;
}

/* ---- packet view: text ---- */

static void print_arp_text(FILE *out, const struct arp_info *arp)
{
    if (!arp->has_addresses) {
        fprintf(out, "ARP op=%u (not Ethernet/IPv4)", arp->operation);
    } else if (arp->operation == 1) {
        fputs("ARP who-has ", out);
        print_addr(out, &arp->target_ip);
        fputs(" tell ", out);
        print_addr(out, &arp->sender_ip);
    } else {
        fprintf(out, "ARP %s ", arp->operation == 2 ? "reply" : "other");
        print_addr(out, &arp->sender_ip);
        fputs(" is-at ", out);
        print_mac(out, arp->sender_mac);
    }
}

static void print_transport_text(FILE *out, const struct packet *pkt)
{
    char flags[FLAGS_TEXT_LEN];
    switch (pkt->transport) {
    case LAYER_TCP:
        format_tcp_flags(pkt->l4.tcp.flags, flags);
        fprintf(out, " TCP [%s] seq=%" PRIu32 " ack=%" PRIu32 " win=%u", flags, pkt->l4.tcp.seq,
                pkt->l4.tcp.ack, pkt->l4.tcp.window);
        break;
    case LAYER_UDP:
        fputs(" UDP", out);
        break;
    case LAYER_ICMP:
    case LAYER_ICMPV6:
        fprintf(out, " %s type=%u code=%u", pkt->transport == LAYER_ICMP ? "ICMP" : "ICMPv6",
                pkt->l4.icmp.type, pkt->l4.icmp.code);
        if (pkt->l4.icmp.is_echo)
            fprintf(out, " id=%u seq=%u", pkt->l4.icmp.id, pkt->l4.icmp.seq);
        break;
    default:
        fprintf(out, " proto=%u", pkt->ip.protocol);
        break;
    }
}

static void print_ip_text(FILE *out, const struct packet *pkt)
{
    const struct ip_info *ip = &pkt->ip;
    if (has_ports(pkt)) {
        print_endpoint(out, &ip->src, pkt->src_port);
        fputs(" > ", out);
        print_endpoint(out, &ip->dst, pkt->dst_port);
    } else {
        print_addr(out, &ip->src);
        fputs(" > ", out);
        print_addr(out, &ip->dst);
    }
    print_transport_text(out, pkt);
    if (ip->fragment_offset != 0 || ip->more_fragments)
        fprintf(out, " frag id=0x%" PRIx32 " offset=%u%s", ip->fragment_id, ip->fragment_offset,
                ip->more_fragments ? "+" : "");
    fprintf(out, " len=%zu", pkt->payload_len);
}

static void print_status_text(FILE *out, enum decode_status status, enum layer layer)
{
    if (status != DECODE_OK)
        fprintf(out, " [%s: %s]", status_name(status), layer_name(layer));
}

void output_packet_text(FILE *out, const struct capture_packet *raw, const struct packet *pkt)
{
    char when[TIME_TEXT_LEN];
    format_time(raw->ts_us, when);
    fprintf(out, "%s ", when);
    for (unsigned i = 0; i < pkt->vlan_count; i++)
        fprintf(out, "vlan %u ", pkt->vlan_ids[i]);

    if (pkt->network == LAYER_ARP) {
        print_arp_text(out, &pkt->arp);
    } else if (pkt->network != LAYER_NONE) {
        print_ip_text(out, pkt);
    } else {
        if (pkt->has_mac) {
            print_mac(out, pkt->src_mac);
            fputs(" > ", out);
            print_mac(out, pkt->dst_mac);
            fputc(' ', out);
        }
        if (pkt->has_ethertype)
            fprintf(out, "ethertype=0x%04x ", pkt->ethertype);
        fprintf(out, "len=%zu", pkt->payload_len);
    }
    print_status_text(out, pkt->status, pkt->error_layer);
    fputc('\n', out);
}

/* ---- packet view: JSON ---- */

/* Every object starts with its type and time. The caller adds more fields, each
 * one with a leading comma, and closes the brace. */
static void json_begin(FILE *out, const char *type, int64_t ts_us)
{
    char when[TIME_TEXT_LEN];
    format_time(ts_us, when);
    fprintf(out, "{\"type\":\"%s\",\"ts\":\"%s\"", type, when);
}

static void json_addr(FILE *out, const char *key, const struct ip_addr *addr)
{
    fprintf(out, ",\"%s\":\"", key);
    print_addr(out, addr);
    fputc('"', out);
}

static void json_mac(FILE *out, const char *key, const uint8_t mac[MAC_LEN])
{
    fprintf(out, ",\"%s\":\"", key);
    print_mac(out, mac);
    fputc('"', out);
}

static void json_link(FILE *out, const struct packet *pkt)
{
    if (pkt->has_mac) {
        json_mac(out, "src_mac", pkt->src_mac);
        json_mac(out, "dst_mac", pkt->dst_mac);
    }
    if (pkt->vlan_count > 0) {
        fputs(",\"vlan\":[", out);
        for (unsigned i = 0; i < pkt->vlan_count; i++)
            fprintf(out, "%s%u", i > 0 ? "," : "", pkt->vlan_ids[i]);
        fputc(']', out);
    }
    if (pkt->has_ethertype)
        fprintf(out, ",\"ethertype\":%u", pkt->ethertype);
}

static void json_arp(FILE *out, const struct arp_info *arp)
{
    fprintf(out, ",\"arp_op\":%u", arp->operation);
    if (!arp->has_addresses)
        return;
    json_mac(out, "sender_mac", arp->sender_mac);
    json_addr(out, "sender_ip", &arp->sender_ip);
    json_mac(out, "target_mac", arp->target_mac);
    json_addr(out, "target_ip", &arp->target_ip);
}

static void json_ip(FILE *out, const struct ip_info *ip)
{
    json_addr(out, "src", &ip->src);
    json_addr(out, "dst", &ip->dst);
    fprintf(out, ",\"ttl\":%u,\"proto\":%u", ip->ttl, ip->protocol);
    if (ip->fragment_offset != 0 || ip->more_fragments)
        fprintf(out, ",\"frag_id\":%" PRIu32 ",\"frag_offset\":%u,\"more_fragments\":%s",
                ip->fragment_id, ip->fragment_offset, ip->more_fragments ? "true" : "false");
}

static void json_transport(FILE *out, const struct packet *pkt)
{
    char flags[FLAGS_TEXT_LEN];
    if (has_ports(pkt))
        fprintf(out, ",\"src_port\":%u,\"dst_port\":%u", pkt->src_port, pkt->dst_port);
    if (pkt->transport == LAYER_TCP) {
        format_tcp_flags(pkt->l4.tcp.flags, flags);
        fprintf(out, ",\"tcp_flags\":\"%s\",\"seq\":%" PRIu32 ",\"ack\":%" PRIu32 ",\"win\":%u",
                flags, pkt->l4.tcp.seq, pkt->l4.tcp.ack, pkt->l4.tcp.window);
    } else if (pkt->transport == LAYER_ICMP || pkt->transport == LAYER_ICMPV6) {
        fprintf(out, ",\"icmp_type\":%u,\"icmp_code\":%u", pkt->l4.icmp.type, pkt->l4.icmp.code);
        if (pkt->l4.icmp.is_echo)
            fprintf(out, ",\"icmp_id\":%u,\"icmp_seq\":%u", pkt->l4.icmp.id, pkt->l4.icmp.seq);
    }
}

static void json_status(FILE *out, enum decode_status status, enum layer layer)
{
    fprintf(out, ",\"status\":\"%s\"", status_name(status));
    if (status != DECODE_OK)
        fprintf(out, ",\"error_layer\":\"%s\"", layer_name(layer));
}

void output_packet_json(FILE *out, const struct capture_packet *raw, const struct packet *pkt)
{
    json_begin(out, "packet", raw->ts_us);
    fprintf(out, ",\"caplen\":%zu,\"len\":%" PRIu32, raw->caplen, raw->wire_len);
    json_status(out, pkt->status, pkt->error_layer);
    json_link(out, pkt);
    if (pkt->network != LAYER_NONE)
        fprintf(out, ",\"network\":\"%s\"", layer_name(pkt->network));
    if (pkt->network == LAYER_ARP)
        json_arp(out, &pkt->arp);
    else if (pkt->network != LAYER_NONE)
        json_ip(out, &pkt->ip);
    if (pkt->transport != LAYER_NONE)
        fprintf(out, ",\"transport\":\"%s\"", layer_name(pkt->transport));
    json_transport(out, pkt);
    fprintf(out, ",\"payload_len\":%zu}\n", pkt->payload_len);
}

/* ---- hex dump ---- */

void output_hexdump(FILE *out, const uint8_t *data, size_t len)
{
    enum { PER_LINE = 16 };
    for (size_t start = 0; start < len; start += PER_LINE) {
        size_t n = len - start < PER_LINE ? len - start : PER_LINE;
        fprintf(out, "    %04zx ", start);
        for (size_t i = 0; i < PER_LINE; i++) {
            if (i < n)
                fprintf(out, " %02x", data[start + i]);
            else
                fputs("   ", out);
        }
        fputs("  ", out);
        for (size_t i = 0; i < n; i++)
            fputc(is_printable(data[start + i]) ? data[start + i] : '.', out);
        fputc('\n', out);
    }
}
