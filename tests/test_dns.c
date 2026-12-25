#include "dns.h"

#include <string.h>

#include "test.h"

enum { HEADER_LEN = 12, MESSAGE_MAX = 2048 };

/* A message under construction. */
struct builder {
    uint8_t data[MESSAGE_MAX];
    size_t len;
};

static struct dns_message msg; /* large: kept off the stack */

static void put(struct builder *b, const void *bytes, size_t len)
{
    if (sizeof b->data - b->len < len) {
        CHECK(false); /* enlarge MESSAGE_MAX */
        return;
    }
    memcpy(b->data + b->len, bytes, len);
    b->len += len;
}

static void put8(struct builder *b, unsigned value)
{
    uint8_t byte = (uint8_t)value;
    put(b, &byte, 1);
}

static void put16(struct builder *b, unsigned value)
{
    put8(b, value >> 8);
    put8(b, value);
}

static void begin(struct builder *b, unsigned questions, unsigned answers)
{
    b->len = 0;
    put16(b, 0x1234);
    put16(b, 0x8180);
    put16(b, questions);
    put16(b, answers);
    put16(b, 0);
    put16(b, 0);
}

static void put_label(struct builder *b, char fill, unsigned len)
{
    put8(b, len);
    for (unsigned i = 0; i < len; i++)
        put8(b, (unsigned char)fill);
}

static void put_pointer(struct builder *b, size_t target)
{
    put16(b, 0xC000U | (unsigned)target);
}

static void put_question_tail(struct builder *b)
{
    put16(b, DNS_TYPE_A);
    put16(b, 1);
}

static void put_a_record_tail(struct builder *b)
{
    put16(b, DNS_TYPE_A);
    put16(b, 1);
    put16(b, 0);
    put16(b, 60);
    put16(b, 4);
    put(b, "\xc0\x00\x02\x01", 4);
}

static enum dns_status parse(const struct builder *b)
{
    return dns_parse(b->data, b->len, &msg);
}

static void test_pointer_cycles(void)
{
    struct builder b;

    begin(&b, 1, 0); /* points to itself */
    put_pointer(&b, HEADER_LEN);
    put_question_tail(&b);
    CHECK(parse(&b) == DNS_MALFORMED);

    begin(&b, 1, 0); /* "a" followed by a pointer back to "a" */
    put_label(&b, 'a', 1);
    put_pointer(&b, HEADER_LEN);
    put_question_tail(&b);
    CHECK(parse(&b) == DNS_MALFORMED);

    begin(&b, 1, 0); /* two pointers that lead to each other */
    put_pointer(&b, HEADER_LEN + 2);
    put_pointer(&b, HEADER_LEN);
    put_question_tail(&b);
    CHECK(parse(&b) == DNS_MALFORMED);
}

static void test_pointer_targets(void)
{
    struct builder b;

    begin(&b, 1, 0); /* outside the packet */
    put_pointer(&b, 0x3FFF);
    put_question_tail(&b);
    CHECK(parse(&b) == DNS_MALFORMED);

    begin(&b, 1, 0); /* into the header, which holds no names */
    put_pointer(&b, HEADER_LEN - 1);
    put_question_tail(&b);
    CHECK(parse(&b) == DNS_MALFORMED);
}

/* A name, then n pointers, each one to the previous. The answer uses the last. */
static enum dns_status parse_with_hops(unsigned hops)
{
    struct builder b;
    begin(&b, 0, 2);
    put8(&b, 0);
    put16(&b, 99); /* unknown type: its RDATA is not interpreted, so it hides the chain */
    put16(&b, 1);
    put16(&b, 0);
    put16(&b, 0);
    put16(&b, 3 + 2 * (hops - 1));
    size_t target = b.len;
    put(&b, "\x01x\x00", 3);
    for (unsigned i = 1; i < hops; i++) {
        size_t here = b.len;
        put_pointer(&b, target);
        target = here;
    }
    put_pointer(&b, target);
    put_a_record_tail(&b);
    return parse(&b);
}

static void test_hop_limit(void)
{
    char text[DNS_NAME_TEXT_LEN];
    CHECK(parse_with_hops(1) == DNS_OK);
    CHECK(parse_with_hops(DNS_MAX_POINTER_HOPS) == DNS_OK);
    dns_name_to_text(&msg.records[1].name, text);
    CHECK(strcmp(text, "x") == 0);
    CHECK(parse_with_hops(DNS_MAX_POINTER_HOPS + 1) == DNS_MALFORMED);
}

static void test_label_limits(void)
{
    struct builder b;

    begin(&b, 1, 0);
    put_label(&b, 'a', 63);
    put8(&b, 0);
    put_question_tail(&b);
    CHECK(parse(&b) == DNS_OK && msg.questions[0].name.len == 65);

    begin(&b, 1, 0); /* 64 has the reserved 0x40 bit pattern */
    put_label(&b, 'a', 64);
    put8(&b, 0);
    put_question_tail(&b);
    CHECK(parse(&b) == DNS_MALFORMED);
}

static enum dns_status parse_long_name(unsigned last_label)
{
    struct builder b;
    begin(&b, 1, 0);
    for (int i = 0; i < 3; i++)
        put_label(&b, 'a', 63);
    put_label(&b, 'b', last_label);
    put8(&b, 0);
    put_question_tail(&b);
    return parse(&b);
}

static void test_name_limit(void)
{
    CHECK(parse_long_name(61) == DNS_OK && msg.questions[0].name.len == 255);
    CHECK(parse_long_name(62) == DNS_MALFORMED);

    /* The limit also holds when compression makes a long name out of few bytes. */
    struct builder b;
    begin(&b, 2, 0);
    for (int i = 0; i < 3; i++)
        put_label(&b, 'a', 63);
    put8(&b, 0);
    put_question_tail(&b);
    put_label(&b, 'b', 63);
    put_pointer(&b, HEADER_LEN);
    put_question_tail(&b);
    CHECK(parse(&b) == DNS_MALFORMED && msg.question_count == 1);
}

static void test_false_counts(void)
{
    struct builder b;
    begin(&b, 1, 65535);
    put_label(&b, 'a', 1);
    put8(&b, 0);
    put_question_tail(&b);
    put_pointer(&b, HEADER_LEN);
    put_a_record_tail(&b);
    CHECK(parse(&b) == DNS_TRUNCATED);
    CHECK(msg.question_count == 1 && msg.record_count == 1); /* what is real is kept */
}

static void test_storage_limit(void)
{
    struct builder b;
    begin(&b, DNS_MAX_QUESTIONS + 1, DNS_MAX_RECORDS + 2);
    for (int i = 0; i < DNS_MAX_QUESTIONS + 1; i++) {
        put8(&b, 0);
        put_question_tail(&b);
    }
    for (int i = 0; i < DNS_MAX_RECORDS + 2; i++) {
        put8(&b, 0);
        put_a_record_tail(&b);
    }
    CHECK(parse(&b) == DNS_OK);
    CHECK(msg.question_count == DNS_MAX_QUESTIONS && msg.record_count == DNS_MAX_RECORDS);
    CHECK(msg.omitted == 3);
}

static void test_name_text_is_safe(void)
{
    static const struct dns_name hostile = {.len = 9, .wire = "\x05\x1b[.\\\xff\x01z"};
    static const struct dns_name root = {.len = 1};
    static const struct dns_name unset = {0};
    char text[DNS_NAME_TEXT_LEN];

    dns_name_to_text(&hostile, text);
    CHECK(strcmp(text, "\\027[\\.\\\\\\255.z") == 0);
    dns_name_to_text(&root, text);
    CHECK(strcmp(text, ".") == 0);
    dns_name_to_text(&unset, text);
    CHECK(strcmp(text, ".") == 0);

    /* Worst case for the buffer: every byte needs four characters. */
    struct dns_name worst = {.len = 255};
    for (size_t pos = 0; pos < 254; pos += 1 + (size_t)worst.wire[pos]) {
        size_t size = 253 - pos < 63 ? 253 - pos : 63;
        worst.wire[pos] = (uint8_t)size;
        memset(worst.wire + pos + 1, 0xFF, size);
    }
    dns_name_to_text(&worst, text);
    CHECK(strlen(text) < DNS_NAME_TEXT_LEN);
}

int main(void)
{
    test_pointer_cycles();
    test_pointer_targets();
    test_hop_limit();
    test_label_limits();
    test_name_limit();
    test_false_counts();
    test_storage_limit();
    test_name_text_is_safe();
    return test_report("dns");
}
