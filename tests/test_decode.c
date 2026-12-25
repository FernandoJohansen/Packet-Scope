#include "decode.h"

#include <string.h>

#include "bytes.h"
#include "test.h"

static void put16(uint8_t *p, unsigned value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

enum { FRAME_LEN = 60, IP_AT = 14, L4_AT = 34 };

/* Ethernet + IPv4 + UDP with 4 bytes of data, padded to the Ethernet minimum. */
static void make_udp_frame(uint8_t f[FRAME_LEN])
{
    memset(f, 0, FRAME_LEN);
    put16(f + 12, 0x0800);
    f[IP_AT] = 0x45;
    put16(f + IP_AT + 2, 20 + 8 + 4);
    f[IP_AT + 9] = IP_PROTO_UDP;
    f[IP_AT + 12] = 192;
    f[IP_AT + 16] = 198;
    put16(f + L4_AT, 1234);
    put16(f + L4_AT + 2, 53);
    put16(f + L4_AT + 4, 8 + 4);
}

static void test_byte_readers(void)
{
    const uint8_t bytes[] = {0x00, 0xFF, 0x80, 0x01, 0xFE};
    CHECK(read_be16(bytes + 1) == 0xFF80); /* unaligned on purpose */
    CHECK(read_be32(bytes + 1) == 0xFF8001FEU);
}

static void test_padding_is_not_payload(void)
{
    uint8_t f[FRAME_LEN];
    struct packet p;
    make_udp_frame(f);
    CHECK(decode_packet(LINK_ETHERNET, f, sizeof f, &p) == DECODE_OK);
    CHECK(p.network == LAYER_IPV4 && p.transport == LAYER_UDP);
    CHECK(p.src_port == 1234 && p.dst_port == 53);
    CHECK(p.ip.src.version == 4 && p.ip.src.bytes[0] == 192 && p.ip.dst.bytes[0] == 198);
    CHECK(p.payload_len == 4 && p.payload == f + L4_AT + 8);
}

/* The same shortage gets a different name depending on who set the limit. */
static void test_truncated_versus_malformed(void)
{
    uint8_t f[FRAME_LEN];
    struct packet p;

    make_udp_frame(f);
    CHECK(decode_packet(LINK_ETHERNET, f, L4_AT + 4, &p) == DECODE_TRUNCATED);
    CHECK(p.network == LAYER_IPV4 && p.transport == LAYER_NONE);

    make_udp_frame(f);
    put16(f + IP_AT + 2, 20 + 4);
    CHECK(decode_packet(LINK_ETHERNET, f, sizeof f, &p) == DECODE_MALFORMED);
    CHECK(p.error_layer == LAYER_UDP && p.transport == LAYER_NONE);
}

static void test_malformed_overrides_truncated(void)
{
    uint8_t f[FRAME_LEN];
    struct packet p;
    make_udp_frame(f);
    put16(f + IP_AT + 2, 1500); /* truncated... */
    put16(f + L4_AT + 4, 3);    /* ...and also inconsistent */
    CHECK(decode_packet(LINK_ETHERNET, f, sizeof f, &p) == DECODE_MALFORMED);
    CHECK(p.error_layer == LAYER_UDP);
}

static void test_later_fragment_has_no_ports(void)
{
    uint8_t f[FRAME_LEN];
    struct packet p;
    make_udp_frame(f);
    put16(f + IP_AT + 6, 1);
    CHECK(decode_packet(LINK_ETHERNET, f, sizeof f, &p) == DECODE_OK);
    CHECK(p.transport == LAYER_NONE && p.src_port == 0 && p.dst_port == 0);
    CHECK(p.ip.fragment_offset == 8 && p.payload_len == 12);
}

static void test_first_fragment_keeps_ports(void)
{
    uint8_t f[FRAME_LEN];
    struct packet p;
    make_udp_frame(f);
    put16(f + IP_AT + 6, 0x2000);
    put16(f + L4_AT + 4, 3000); /* length of the whole datagram */
    CHECK(decode_packet(LINK_ETHERNET, f, sizeof f, &p) == DECODE_OK);
    CHECK(p.transport == LAYER_UDP && p.dst_port == 53 && p.payload_len == 4);

    put16(f + IP_AT + 6, 0); /* without the fragment flag the same length is a lie */
    CHECK(decode_packet(LINK_ETHERNET, f, sizeof f, &p) == DECODE_MALFORMED);
}

static void test_empty_input(void)
{
    struct packet p;
    static const enum link_type links[] = {LINK_ETHERNET, LINK_SLL, LINK_SLL2, LINK_RAW_IP};
    for (size_t i = 0; i < sizeof links / sizeof links[0]; i++) {
        CHECK(decode_packet(links[i], NULL, 0, &p) == DECODE_TRUNCATED);
        CHECK(p.error_layer == LAYER_LINK && p.payload_len == 0);
    }
}

int main(void)
{
    test_byte_readers();
    test_padding_is_not_payload();
    test_truncated_versus_malformed();
    test_malformed_overrides_truncated();
    test_later_fragment_has_no_ports();
    test_first_fragment_keeps_ports();
    test_empty_input();
    return test_report("decode");
}
