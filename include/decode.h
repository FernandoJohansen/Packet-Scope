/* Packet decoder. Pure: no I/O, no allocation, no global state, no libpcap.
 * Every byte of the input is treated as hostile. */
#ifndef PKTSCOPE_DECODE_H
#define PKTSCOPE_DECODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DECODE_MAX_VLAN_TAGS 4
#define DECODE_MAX_IPV6_EXTENSIONS 8

#define MAC_LEN 6
#define IPV4_LEN 4
#define IPV6_LEN 16

enum link_type {
    LINK_ETHERNET,
    LINK_SLL,
    LINK_SLL2,
    LINK_RAW_IP,
};

/* Ordered by severity: a worse status replaces a milder one. */
enum decode_status {
    DECODE_OK,
    DECODE_TRUNCATED, /* the capture ends before the packet does */
    DECODE_MALFORMED, /* the packet contradicts itself */
};

enum layer {
    LAYER_NONE,
    LAYER_LINK,
    LAYER_VLAN,
    LAYER_ARP,
    LAYER_IPV4,
    LAYER_IPV6,
    LAYER_TCP,
    LAYER_UDP,
    LAYER_ICMP,
    LAYER_ICMPV6,
};

enum ip_protocol {
    IP_PROTO_ICMP = 1,
    IP_PROTO_TCP = 6,
    IP_PROTO_UDP = 17,
    IP_PROTO_ICMPV6 = 58,
};

enum tcp_flag {
    TCP_FIN = 0x01,
    TCP_SYN = 0x02,
    TCP_RST = 0x04,
    TCP_PSH = 0x08,
    TCP_ACK = 0x10,
    TCP_URG = 0x20,
    TCP_ECE = 0x40,
    TCP_CWR = 0x80,
};

struct ip_addr {
    uint8_t version;         /* 4 or 6 */
    uint8_t bytes[IPV6_LEN]; /* IPv4 uses the first 4; the rest stays zero */
};

struct arp_info {
    uint16_t operation;
    bool has_addresses; /* false when it is not Ethernet/IPv4 ARP */
    uint8_t sender_mac[MAC_LEN];
    uint8_t target_mac[MAC_LEN];
    struct ip_addr sender_ip;
    struct ip_addr target_ip;
};

struct ip_info {
    struct ip_addr src;
    struct ip_addr dst;
    uint8_t ttl;
    uint8_t protocol; /* after the IPv6 extension headers, if any */
    bool more_fragments;
    uint16_t fragment_offset; /* in bytes; when not 0 there is no transport header */
    uint32_t fragment_id;
};

struct tcp_info {
    uint32_t seq;
    uint32_t ack;
    uint16_t window;
    uint8_t flags; /* enum tcp_flag */
};

struct icmp_info {
    uint8_t type;
    uint8_t code;
    bool is_echo; /* id and seq are valid */
    uint16_t id;
    uint16_t seq;
};

struct packet {
    enum decode_status status;
    enum layer error_layer; /* where status was set; LAYER_NONE when it is DECODE_OK */

    bool has_mac;
    uint8_t src_mac[MAC_LEN];
    uint8_t dst_mac[MAC_LEN];
    bool has_ethertype;
    uint16_t ethertype; /* innermost, after VLAN tags */
    uint8_t vlan_count;
    uint16_t vlan_ids[DECODE_MAX_VLAN_TAGS];

    /* Innermost layers that were decoded; LAYER_NONE when there is none. */
    enum layer network;   /* ARP, IPV4 or IPV6 */
    enum layer transport; /* TCP, UDP, ICMP or ICMPV6 */

    struct arp_info arp;
    struct ip_info ip;
    uint16_t src_port; /* TCP and UDP */
    uint16_t dst_port;
    union {
        struct tcp_info tcp;
        struct icmp_info icmp;
    } l4;

    /* What follows the innermost decoded header, without link-layer padding. After
     * an error, the bytes left unread. Points into the input buffer. */
    const uint8_t *payload;
    size_t payload_len;
};

/* Decodes `caplen` captured bytes. Always fills *out with whatever was valid,
 * and returns out->status. */
enum decode_status decode_packet(enum link_type link, const uint8_t *data, size_t caplen,
                                 struct packet *out);

const char *layer_name(enum layer layer);

#endif
