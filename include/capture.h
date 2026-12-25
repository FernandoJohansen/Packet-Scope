/* The only module that knows libpcap. */
#ifndef PKTSCOPE_CAPTURE_H
#define PKTSCOPE_CAPTURE_H

#include <stddef.h>
#include <stdint.h>

#include "decode.h"

#define CAPTURE_ERROR_LEN 1024

struct capture;

struct capture_packet {
    int64_t ts_us; /* microseconds since the epoch, never negative */
    const uint8_t *data;
    size_t caplen;
    uint32_t wire_len;
};

typedef void (*capture_handler)(void *user, const struct capture_packet *raw);

enum capture_end {
    CAPTURE_FINISHED,
    CAPTURE_INTERRUPTED, /* capture_break was called */
    CAPTURE_FAILED,
};

/* On failure these return NULL or false and write a message to error. */
struct capture *capture_open_file(const char *path, char error[CAPTURE_ERROR_LEN]);

/* False when the link type is one the decoder does not know. */
bool capture_link_type(const struct capture *cap, enum link_type *link,
                       char error[CAPTURE_ERROR_LEN]);

/* Delivers up to max_packets packets (0: no limit) to the handler. */
enum capture_end capture_run(struct capture *cap, int max_packets, capture_handler handler,
                             void *user, char error[CAPTURE_ERROR_LEN]);

/* Makes capture_run return early. Async-signal-safe. */
void capture_break(struct capture *cap);

void capture_close(struct capture *cap);

#endif
