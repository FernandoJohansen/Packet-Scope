/* DNS message parser (RFC 1035). Pure, like decode.h: no I/O, no allocation. */
#ifndef PKTSCOPE_DNS_H
#define PKTSCOPE_DNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "decode.h"

#define DNS_PORT 53
#define DNS_MAX_LABEL 63
#define DNS_MAX_NAME 255 /* on the wire: length bytes and the root label included */
#define DNS_MAX_POINTER_HOPS 32
#define DNS_MAX_QUESTIONS 4
#define DNS_MAX_RECORDS 32

/* Every wire byte may become \DDD, plus the terminator. */
#define DNS_NAME_TEXT_LEN (DNS_MAX_NAME * 4 + 1)

enum dns_status {
    DNS_OK,
    DNS_TRUNCATED, /* the message ends before what its counts and lengths promise */
    DNS_MALFORMED,
};

enum dns_type {
    DNS_TYPE_A = 1,
    DNS_TYPE_NS = 2,
    DNS_TYPE_CNAME = 5,
    DNS_TYPE_PTR = 12,
    DNS_TYPE_MX = 15,
    DNS_TYPE_TXT = 16,
    DNS_TYPE_AAAA = 28,
    DNS_TYPE_OPT = 41,
};

enum dns_section {
    DNS_ANSWER,
    DNS_AUTHORITY,
    DNS_ADDITIONAL,
};

/* Uncompressed wire format. Keeping labels apart, instead of joining them with
 * dots here, preserves the difference between a separator and a '.' in a label. */
struct dns_name {
    uint8_t len;
    uint8_t wire[DNS_MAX_NAME];
};

struct dns_question {
    struct dns_name name;
    uint16_t type;
    uint16_t class;
};

struct dns_record {
    enum dns_section section;
    struct dns_name name;
    uint16_t type;
    uint16_t class;
    uint32_t ttl;
    bool decoded; /* the union is valid; false for types and classes not handled */
    union {
        struct ip_addr address; /* A, AAAA */
        struct {
            uint16_t preference; /* MX only */
            struct dns_name name;
        } host; /* CNAME, MX, NS, PTR */
    } data;
    /* Raw RDATA, inside the message. For TXT, a checked list of <length, bytes>. */
    const uint8_t *rdata;
    uint16_t rdata_len;
};

struct dns_message {
    uint16_t id;
    bool is_response;
    bool truncation_flag; /* TC: the server cut the answer to fit in UDP */
    uint8_t opcode;
    uint8_t rcode;
    /* Only the first entries are stored; the rest is checked and counted. */
    unsigned question_count;
    unsigned record_count;
    unsigned omitted;
    struct dns_question questions[DNS_MAX_QUESTIONS];
    struct dns_record records[DNS_MAX_RECORDS];
};

/* Fills *out with everything that came before the first error, if there is one. */
enum dns_status dns_parse(const uint8_t *data, size_t len, struct dns_message *out);

/* Writes the name in presentation format: labels joined by dots, and any byte
 * that is not a visible ASCII character as \DDD. The result is always safe to
 * print. */
void dns_name_to_text(const struct dns_name *name, char text[DNS_NAME_TEXT_LEN]);

/* NULL for types without a name here. */
const char *dns_type_name(uint16_t type);

#endif
