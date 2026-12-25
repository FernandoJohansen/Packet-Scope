/* libFuzzer target for dns_parse and dns_name_to_text. */
#include <stdlib.h>
#include <string.h>

#include "dns.h"

static void require(bool condition)
{
    if (!condition)
        abort();
}

/* The property that keeps a hostile name from reaching the terminal as code. */
static void check_name(const struct dns_name *name)
{
    char text[DNS_NAME_TEXT_LEN];
    require(name->len >= 1 && name->wire[name->len - 1] == 0);
    dns_name_to_text(name, text);
    size_t len = strlen(text);
    require(len > 0 && len < sizeof text);
    for (size_t i = 0; i < len; i++)
        require(text[i] > 0x20 && text[i] < 0x7F);
}

static void check_record(const struct dns_record *record, const uint8_t *data, size_t size)
{
    check_name(&record->name);
    require(record->rdata >= data && record->rdata <= data + size);
    require(record->rdata_len <= (size_t)(data + size - record->rdata));
    if (!record->decoded)
        return;
    switch (record->type) {
    case DNS_TYPE_CNAME:
    case DNS_TYPE_MX:
    case DNS_TYPE_NS:
    case DNS_TYPE_PTR:
        check_name(&record->data.host.name);
        break;
    case DNS_TYPE_TXT: {
        /* The same walk that output.c does, trusting the parser's validation. */
        size_t pos = 0;
        while (pos < record->rdata_len)
            pos += 1 + (size_t)record->rdata[pos];
        require(pos == record->rdata_len);
        break;
    }
    default:
        break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static struct dns_message msg;
    dns_parse(data, size, &msg);
    require(msg.question_count <= DNS_MAX_QUESTIONS && msg.record_count <= DNS_MAX_RECORDS);
    for (unsigned i = 0; i < msg.question_count; i++)
        check_name(&msg.questions[i].name);
    for (unsigned i = 0; i < msg.record_count; i++)
        check_record(&msg.records[i], data, size);
    return 0;
}
