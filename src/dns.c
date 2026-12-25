#include "dns.h"

#include <string.h>

#include "bytes.h"

enum {
    HEADER_LEN = 12,
    QUESTION_FIXED_LEN = 4,
    RECORD_FIXED_LEN = 10,
    CLASS_IN = 1,
    LABEL_KIND_MASK = 0xC0,
    LABEL_POINTER = 0xC0,
};

struct message {
    const uint8_t *data;
    size_t len;
    size_t pos; /* always <= len */
};

static const uint8_t *take(struct message *m, size_t n)
{
    if (m->len - m->pos < n)
        return NULL;
    const uint8_t *start = m->data + m->pos;
    m->pos += n;
    return start;
}

static enum dns_status append_label(struct dns_name *name, const uint8_t *label, size_t size)
{
    if ((size_t)(DNS_MAX_NAME - name->len) < size)
        return DNS_MALFORMED;
    memcpy(name->wire + name->len, label, size);
    name->len = (uint8_t)(name->len + size);
    return DNS_OK;
}

/* Reads a name at m->pos and leaves m->pos after it. The part of the name that is
 * in place must end by `end`; what a pointer leads to may be anywhere before.
 *
 * Termination: a pointer must lead to before the start of the run of labels that
 * contains it. So each jump lands strictly lower than the previous one, and no
 * cycle can exist. The hop limit only bounds the cost. */
static enum dns_status read_name(struct message *m, size_t end, struct dns_name *name)
{
    size_t pos = m->pos;
    size_t run_start = pos;
    unsigned hops = 0;
    name->len = 0;

    for (;;) {
        if (pos >= end)
            return DNS_TRUNCATED;
        size_t head = m->data[pos];

        if ((head & LABEL_KIND_MASK) == LABEL_POINTER) {
            if (end - pos < 2)
                return DNS_TRUNCATED;
            size_t target = read_be16(m->data + pos) & 0x3FFF;
            if (hops == 0)
                m->pos = pos + 2;
            if (target < HEADER_LEN || target >= run_start || ++hops > DNS_MAX_POINTER_HOPS)
                return DNS_MALFORMED;
            pos = run_start = target;
            end = m->len;
            continue;
        }
        if (head > DNS_MAX_LABEL) /* 0x40 and 0x80 prefixes: reserved */
            return DNS_MALFORMED;
        if (end - pos < 1 + head)
            return DNS_TRUNCATED;
        if (append_label(name, m->data + pos, 1 + head) != DNS_OK)
            return DNS_MALFORMED;
        pos += 1 + head;
        if (head == 0)
            break;
    }
    if (hops == 0)
        m->pos = pos;
    return DNS_OK;
}

static bool is_valid_txt(const uint8_t *rdata, size_t len)
{
    if (len == 0) /* at least one string is required, even if empty */
        return false;
    size_t pos = 0;
    while (pos < len) {
        size_t size = 1 + (size_t)rdata[pos];
        if (len - pos < size)
            return false;
        pos += size;
    }
    return true;
}

/* A name in RDATA must fill it exactly, after `skip` bytes of other fields. */
static bool read_rdata_name(const struct message *m, size_t start, size_t skip,
                            struct dns_record *record)
{
    if (record->rdata_len < skip)
        return false;
    size_t end = start + record->rdata_len; /* already checked against m->len */
    struct message inner = {.data = m->data, .len = m->len, .pos = start + skip};
    return read_name(&inner, end, &record->data.host.name) == DNS_OK && inner.pos == end;
}

static struct ip_addr read_address(uint8_t version, const uint8_t *bytes, size_t len)
{
    struct ip_addr address = {.version = version};
    memcpy(address.bytes, bytes, len);
    return address;
}

/* The RDATA is complete, so any problem inside it is a lie and not a cut. */
static enum dns_status decode_rdata(const struct message *m, size_t start,
                                    struct dns_record *record)
{
    bool valid = false;
    if (record->class != CLASS_IN)
        return DNS_OK;

    switch (record->type) {
    case DNS_TYPE_A:
        valid = record->rdata_len == IPV4_LEN;
        if (valid)
            record->data.address = read_address(4, record->rdata, IPV4_LEN);
        break;
    case DNS_TYPE_AAAA:
        valid = record->rdata_len == IPV6_LEN;
        if (valid)
            record->data.address = read_address(6, record->rdata, IPV6_LEN);
        break;
    case DNS_TYPE_CNAME:
    case DNS_TYPE_NS:
    case DNS_TYPE_PTR:
        valid = read_rdata_name(m, start, 0, record);
        break;
    case DNS_TYPE_MX:
        valid = read_rdata_name(m, start, 2, record);
        if (valid)
            record->data.host.preference = read_be16(record->rdata);
        break;
    case DNS_TYPE_TXT:
        valid = is_valid_txt(record->rdata, record->rdata_len);
        break;
    default:
        return DNS_OK;
    }
    record->decoded = valid;
    return valid ? DNS_OK : DNS_MALFORMED;
}

static enum dns_status read_question(struct message *m, struct dns_question *question)
{
    enum dns_status status = read_name(m, m->len, &question->name);
    if (status != DNS_OK)
        return status;
    const uint8_t *fixed = take(m, QUESTION_FIXED_LEN);
    if (fixed == NULL)
        return DNS_TRUNCATED;
    question->type = read_be16(fixed);
    question->class = read_be16(fixed + 2);
    return DNS_OK;
}

static enum dns_status read_record(struct message *m, enum dns_section section,
                                   struct dns_record *record)
{
    memset(record, 0, sizeof *record);
    record->section = section;
    enum dns_status status = read_name(m, m->len, &record->name);
    if (status != DNS_OK)
        return status;
    const uint8_t *fixed = take(m, RECORD_FIXED_LEN);
    if (fixed == NULL)
        return DNS_TRUNCATED;
    record->type = read_be16(fixed);
    record->class = read_be16(fixed + 2);
    record->ttl = read_be32(fixed + 4);
    record->rdata_len = read_be16(fixed + 8);

    size_t start = m->pos;
    record->rdata = take(m, record->rdata_len);
    if (record->rdata == NULL)
        return DNS_TRUNCATED;
    return decode_rdata(m, start, record);
}

/* The counts come from the packet, but every entry consumes bytes or fails, so
 * the loops below are bounded by the message size and not by the counts. */
static enum dns_status read_questions(struct message *m, unsigned count, struct dns_message *out)
{
    for (unsigned i = 0; i < count; i++) {
        struct dns_question question;
        enum dns_status status = read_question(m, &question);
        if (status != DNS_OK)
            return status;
        if (out->question_count < DNS_MAX_QUESTIONS)
            out->questions[out->question_count++] = question;
        else
            out->omitted++;
    }
    return DNS_OK;
}

static enum dns_status read_records(struct message *m, enum dns_section section, unsigned count,
                                    struct dns_message *out)
{
    for (unsigned i = 0; i < count; i++) {
        struct dns_record record;
        enum dns_status status = read_record(m, section, &record);
        if (status != DNS_OK)
            return status;
        if (out->record_count < DNS_MAX_RECORDS)
            out->records[out->record_count++] = record;
        else
            out->omitted++;
    }
    return DNS_OK;
}

enum dns_status dns_parse(const uint8_t *data, size_t len, struct dns_message *out)
{
    struct message m = {.data = data, .len = len, .pos = 0};
    memset(out, 0, sizeof *out);

    const uint8_t *h = take(&m, HEADER_LEN);
    if (h == NULL)
        return DNS_TRUNCATED;
    out->id = read_be16(h);
    out->is_response = (h[2] & 0x80) != 0;
    out->opcode = (h[2] >> 3) & 0x0F;
    out->truncation_flag = (h[2] & 0x02) != 0;
    out->rcode = h[3] & 0x0F;

    enum dns_status status = read_questions(&m, read_be16(h + 4), out);
    if (status == DNS_OK)
        status = read_records(&m, DNS_ANSWER, read_be16(h + 6), out);
    if (status == DNS_OK)
        status = read_records(&m, DNS_AUTHORITY, read_be16(h + 8), out);
    if (status == DNS_OK)
        status = read_records(&m, DNS_ADDITIONAL, read_be16(h + 10), out);
    return status;
}

/* Returns the position after what it wrote: at most 4 characters. */
static char *put_label_byte(char *text, uint8_t byte)
{
    if (byte > 0x20 && byte < 0x7F && byte != '.' && byte != '\\') {
        *text++ = (char)byte;
        return text;
    }
    *text++ = '\\';
    if (byte == '.' || byte == '\\') {
        *text++ = (char)byte;
        return text;
    }
    *text++ = (char)('0' + byte / 100);
    *text++ = (char)('0' + byte / 10 % 10);
    *text++ = (char)('0' + byte % 10);
    return text;
}

void dns_name_to_text(const struct dns_name *name, char text[DNS_NAME_TEXT_LEN])
{
    size_t pos = 0;
    if (name->len <= 1)
        *text++ = '.';
    while (pos < name->len && name->wire[pos] != 0) {
        size_t label_end = pos + 1 + name->wire[pos];
        if (pos > 0)
            *text++ = '.';
        for (pos++; pos < label_end; pos++)
            text = put_label_byte(text, name->wire[pos]);
    }
    *text = '\0';
}

const char *dns_type_name(uint16_t type)
{
    switch (type) {
    case DNS_TYPE_A:
        return "A";
    case DNS_TYPE_NS:
        return "NS";
    case DNS_TYPE_CNAME:
        return "CNAME";
    case DNS_TYPE_PTR:
        return "PTR";
    case DNS_TYPE_MX:
        return "MX";
    case DNS_TYPE_TXT:
        return "TXT";
    case DNS_TYPE_AAAA:
        return "AAAA";
    case DNS_TYPE_OPT:
        return "OPT";
    default:
        return NULL;
    }
}
