#include "output.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <string.h>
#include <time.h>

#define TIME_TEXT_LEN 64
#define ENDPOINT_TEXT_LEN (INET6_ADDRSTRLEN + 8) /* brackets, colon and port */
#define FLAGS_TEXT_LEN 9                         /* 8 flags and the terminator */

static bool is_printable(uint8_t byte)
{
    return byte >= 0x20 && byte <= 0x7E;
}

void output_escaped(FILE *out, const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (bytes[i] == '\\' || bytes[i] == '"')
            fprintf(out, "\\%c", bytes[i]);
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

static void format_addr(const struct ip_addr *addr, char text[INET6_ADDRSTRLEN])
{
    if (inet_ntop(addr->version == 4 ? AF_INET : AF_INET6, addr->bytes, text, INET6_ADDRSTRLEN) ==
        NULL)
        snprintf(text, INET6_ADDRSTRLEN, "?");
}

static void print_addr(FILE *out, const struct ip_addr *addr)
{
    char text[INET6_ADDRSTRLEN];
    format_addr(addr, text);
    fputs(text, out);
}

/* The brackets keep an IPv6 address apart from the port. */
static void format_endpoint(const struct ip_addr *addr, uint16_t port, char text[ENDPOINT_TEXT_LEN])
{
    char address[INET6_ADDRSTRLEN];
    format_addr(addr, address);
    snprintf(text, ENDPOINT_TEXT_LEN, addr->version == 6 ? "[%s]:%u" : "%s:%u", address, port);
}

static void print_endpoint(FILE *out, const struct ip_addr *addr, uint16_t port)
{
    char text[ENDPOINT_TEXT_LEN];
    format_endpoint(addr, port, text);
    fputs(text, out);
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

/* ---- DNS view ---- */

static void format_dns_type(uint16_t type, char text[16])
{
    const char *name = dns_type_name(type);
    if (name != NULL)
        snprintf(text, 16, "%s", name);
    else
        snprintf(text, 16, "TYPE%u", type); /* RFC 3597 notation */
}

static void format_dns_rcode(uint8_t rcode, char text[16])
{
    static const char *const names[] = {"NOERROR",  "FORMERR", "SERVFAIL",
                                        "NXDOMAIN", "NOTIMP",  "REFUSED"};
    if (rcode < sizeof names / sizeof names[0])
        snprintf(text, 16, "%s", names[rcode]);
    else
        snprintf(text, 16, "RCODE%u", rcode);
}

/* OPT is EDNS signaling dressed as a record: its fields have other meanings. */
static bool is_real_record(const struct dns_record *record)
{
    return record->type != DNS_TYPE_OPT;
}

static void print_dns_name(FILE *out, const struct dns_name *name)
{
    char text[DNS_NAME_TEXT_LEN];
    dns_name_to_text(name, text);
    fputs(text, out);
}

static void json_dns_name(FILE *out, const char *key, const struct dns_name *name)
{
    char text[DNS_NAME_TEXT_LEN];
    dns_name_to_text(name, text);
    fprintf(out, "\"%s\":", key);
    output_json_string(out, (const uint8_t *)text, strlen(text));
}

static void print_txt_text(FILE *out, const struct dns_record *record)
{
    for (size_t pos = 0; pos < record->rdata_len; pos += 1 + (size_t)record->rdata[pos]) {
        fputs(pos > 0 ? " \"" : "\"", out);
        output_escaped(out, record->rdata + pos + 1, record->rdata[pos]);
        fputc('"', out);
    }
}

static void print_rdata_text(FILE *out, const struct dns_record *record)
{
    if (!record->decoded) {
        fprintf(out, "(%u bytes)", record->rdata_len);
        return;
    }
    switch (record->type) {
    case DNS_TYPE_A:
    case DNS_TYPE_AAAA:
        print_addr(out, &record->data.address);
        break;
    case DNS_TYPE_TXT:
        print_txt_text(out, record);
        break;
    case DNS_TYPE_MX:
        fprintf(out, "%u ", record->data.host.preference);
        print_dns_name(out, &record->data.host.name);
        break;
    default:
        print_dns_name(out, &record->data.host.name);
        break;
    }
}

static void print_record_text(FILE *out, const struct dns_record *record)
{
    static const char *const sections[] = {
        [DNS_ANSWER] = "answer", [DNS_AUTHORITY] = "authority", [DNS_ADDITIONAL] = "additional"};
    char type[16];
    format_dns_type(record->type, type);
    fprintf(out, "    %s: ", sections[record->section]);
    print_dns_name(out, &record->name);
    fprintf(out, " %" PRIu32 " %s ", record->ttl, type);
    print_rdata_text(out, record);
    fputc('\n', out);
}

void output_dns_text(FILE *out, const struct capture_packet *raw, const struct packet *pkt,
                     const struct dns_message *dns, enum decode_status status)
{
    char when[TIME_TEXT_LEN];
    char word[16];
    format_time(raw->ts_us, when);
    fprintf(out, "%s ", when);
    print_endpoint(out, &pkt->ip.src, pkt->src_port);
    fputs(" > ", out);
    print_endpoint(out, &pkt->ip.dst, pkt->dst_port);
    fprintf(out, " DNS %s id=0x%04x", dns->is_response ? "response" : "query", dns->id);
    if (dns->is_response) {
        format_dns_rcode(dns->rcode, word);
        fprintf(out, " %s", word);
    }
    for (unsigned i = 0; i < dns->question_count; i++) {
        format_dns_type(dns->questions[i].type, word);
        fprintf(out, " %s ", word);
        print_dns_name(out, &dns->questions[i].name);
    }
    if (dns->truncation_flag)
        fputs(" [TC]", out);
    if (dns->omitted > 0)
        fprintf(out, " [%u entries omitted]", dns->omitted);
    if (status != DECODE_OK)
        fprintf(out, " [%s: dns]", status_name(status));
    fputc('\n', out);
    for (unsigned i = 0; i < dns->record_count; i++) {
        if (is_real_record(&dns->records[i]))
            print_record_text(out, &dns->records[i]);
    }
}

/* One string per <length, bytes> item: joining them would lose the boundaries. */
static void json_txt(FILE *out, const struct dns_record *record)
{
    fputs(",\"txt\":[", out);
    for (size_t pos = 0; pos < record->rdata_len; pos += 1 + (size_t)record->rdata[pos]) {
        if (pos > 0)
            fputc(',', out);
        output_json_string(out, record->rdata + pos + 1, record->rdata[pos]);
    }
    fputc(']', out);
}

static void json_rdata(FILE *out, const struct dns_record *record)
{
    if (!record->decoded) {
        fprintf(out, ",\"rdata_len\":%u", record->rdata_len);
        return;
    }
    switch (record->type) {
    case DNS_TYPE_A:
    case DNS_TYPE_AAAA:
        json_addr(out, "address", &record->data.address);
        break;
    case DNS_TYPE_TXT:
        json_txt(out, record);
        break;
    default:
        if (record->type == DNS_TYPE_MX)
            fprintf(out, ",\"preference\":%u", record->data.host.preference);
        fputc(',', out);
        json_dns_name(out, "target", &record->data.host.name);
        break;
    }
}

static void json_dns_section(FILE *out, const char *key, enum dns_section section,
                             const struct dns_message *dns)
{
    const char *separator = "";
    char type[16];
    fprintf(out, ",\"%s\":[", key);
    for (unsigned i = 0; i < dns->record_count; i++) {
        const struct dns_record *record = &dns->records[i];
        if (record->section != section || !is_real_record(record))
            continue;
        format_dns_type(record->type, type);
        fprintf(out, "%s{", separator);
        json_dns_name(out, "name", &record->name);
        fprintf(out, ",\"rtype\":\"%s\",\"ttl\":%" PRIu32, type, record->ttl);
        json_rdata(out, record);
        fputc('}', out);
        separator = ",";
    }
    fputc(']', out);
}

static void json_dns_questions(FILE *out, const struct dns_message *dns)
{
    char type[16];
    fputs(",\"questions\":[", out);
    for (unsigned i = 0; i < dns->question_count; i++) {
        format_dns_type(dns->questions[i].type, type);
        fputs(i > 0 ? ",{" : "{", out);
        json_dns_name(out, "name", &dns->questions[i].name);
        fprintf(out, ",\"qtype\":\"%s\"}", type);
    }
    fputc(']', out);
}

void output_dns_json(FILE *out, const struct capture_packet *raw, const struct packet *pkt,
                     const struct dns_message *dns, enum decode_status status)
{
    char rcode[16];
    json_begin(out, "dns", raw->ts_us);
    fprintf(out, ",\"status\":\"%s\"", status_name(status));
    json_addr(out, "src", &pkt->ip.src);
    json_addr(out, "dst", &pkt->ip.dst);
    fprintf(out, ",\"src_port\":%u,\"dst_port\":%u,\"id\":%u,\"response\":%s", pkt->src_port,
            pkt->dst_port, dns->id, dns->is_response ? "true" : "false");
    if (dns->is_response) {
        format_dns_rcode(dns->rcode, rcode);
        fprintf(out, ",\"rcode\":\"%s\"", rcode);
    }
    fprintf(out, ",\"tc\":%s,\"omitted\":%u", dns->truncation_flag ? "true" : "false",
            dns->omitted);
    json_dns_questions(out, dns);
    json_dns_section(out, "answers", DNS_ANSWER, dns);
    json_dns_section(out, "authority", DNS_AUTHORITY, dns);
    json_dns_section(out, "additional", DNS_ADDITIONAL, dns);
    fputs("}\n", out);
}

/* ---- flow view ---- */

static const char *flow_state_name(enum flow_state state)
{
    static const char *const names[] = {
        [FLOW_UDP] = "-",
        [FLOW_SYN_SENT] = "SYN_SENT",
        [FLOW_SYN_RECEIVED] = "SYN_RECV",
        [FLOW_ESTABLISHED] = "ESTABLISHED",
        [FLOW_CLOSING] = "CLOSING",
        [FLOW_CLOSED] = "CLOSED",
        [FLOW_RESET] = "RESET",
    };
    return names[state];
}

static const char *flow_end_name(enum flow_end reason)
{
    static const char *const names[] = {
        [FLOW_END_OF_CAPTURE] = "end",
        [FLOW_END_IDLE] = "idle",
        [FLOW_END_EVICTED] = "evicted",
        [FLOW_END_REUSED] = "reused",
    };
    return names[reason];
}

static const char *flow_protocol_name(const struct flow *flow)
{
    return flow->protocol == IP_PROTO_TCP ? "TCP" : "UDP";
}

void output_flow_header(FILE *out)
{
    fprintf(out, "%-27s  %11s  %-5s  %-21s  %-21s  %-11s  %15s  %21s  %s\n", "START", "DURATION",
            "PROTO", "CLIENT", "SERVER", "STATE", "PACKETS OUT/IN", "BYTES OUT/IN", "ENDED");
}

void output_flow_text(FILE *out, const struct flow *flow, enum flow_end reason)
{
    char start[TIME_TEXT_LEN];
    char client[ENDPOINT_TEXT_LEN];
    char server[ENDPOINT_TEXT_LEN];
    int64_t duration = flow->last_us - flow->first_us;
    format_time(flow->first_us, start);
    format_endpoint(&flow->client.addr, flow->client.port, client);
    format_endpoint(&flow->server.addr, flow->server.port, server);
    fprintf(out,
            "%-27s  %4" PRId64 ".%06" PRId64 "  %-5s  %-21s  %-21s  %-11s  %7" PRIu64 "/%-7" PRIu64
            "  %10" PRIu64 "/%-10" PRIu64 "  %s\n",
            start, duration / 1000000, duration % 1000000, flow_protocol_name(flow), client, server,
            flow_state_name(flow->state), flow->from_client.packets, flow->from_server.packets,
            flow->from_client.bytes, flow->from_server.bytes, flow_end_name(reason));
}

void output_flow_json(FILE *out, const struct flow *flow, enum flow_end reason)
{
    char last[TIME_TEXT_LEN];
    format_time(flow->last_us, last);
    json_begin(out, "flow", flow->first_us);
    fprintf(out, ",\"last_ts\":\"%s\",\"transport\":\"%s\"", last,
            flow->protocol == IP_PROTO_TCP ? "tcp" : "udp");
    json_addr(out, "client", &flow->client.addr);
    fprintf(out, ",\"client_port\":%u", flow->client.port);
    json_addr(out, "server", &flow->server.addr);
    fprintf(out, ",\"server_port\":%u", flow->server.port);
    if (flow->state != FLOW_UDP)
        fprintf(out, ",\"state\":\"%s\"", flow_state_name(flow->state));
    fprintf(out,
            ",\"packets_out\":%" PRIu64 ",\"packets_in\":%" PRIu64 ",\"bytes_out\":%" PRIu64
            ",\"bytes_in\":%" PRIu64 ",\"ended\":\"%s\"}\n",
            flow->from_client.packets, flow->from_server.packets, flow->from_client.bytes,
            flow->from_server.bytes, flow_end_name(reason));
}

/* ---- alerts ---- */

void output_alert_text(FILE *out, const struct scan_alert *alert)
{
    char when[TIME_TEXT_LEN];
    int64_t duration = alert->last_us - alert->first_us;
    format_time(alert->last_us, when);
    fprintf(out, "ALERT %s port scan: ", when);
    print_addr(out, &alert->src);
    fputs(" > ", out);
    print_addr(out, &alert->dst);
    fprintf(out, ", %u distinct ports in %" PRId64 ".%06" PRId64 " s\n", alert->ports,
            duration / 1000000, duration % 1000000);
}

void output_alert_json(FILE *out, const struct scan_alert *alert)
{
    char first[TIME_TEXT_LEN];
    format_time(alert->first_us, first);
    json_begin(out, "alert", alert->last_us);
    fputs(",\"alert\":\"port_scan\"", out);
    json_addr(out, "src", &alert->src);
    json_addr(out, "dst", &alert->dst);
    fprintf(out, ",\"ports\":%u,\"first_ts\":\"%s\"}\n", alert->ports, first);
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
