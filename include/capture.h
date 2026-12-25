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

struct capture_interface {
    const char *name;
    const char *description; /* may be NULL */
    bool up;
    bool loopback;
};

typedef void (*capture_interface_handler)(void *user, const struct capture_interface *interface);

enum capture_end {
    CAPTURE_FINISHED,
    CAPTURE_INTERRUPTED, /* capture_break was called */
    CAPTURE_FAILED,
};

/* On failure these return NULL or false and write a message to error. */
struct capture *capture_open_file(const char *path, char error[CAPTURE_ERROR_LEN]);

/* *warning is set to a message when the capture opened with a caveat, and to an
 * empty string otherwise. */
struct capture *capture_open_live(const char *interface, char warning[CAPTURE_ERROR_LEN],
                                  char error[CAPTURE_ERROR_LEN]);

/* Under sudo, becomes the invoking user for good. Does nothing when the process
 * is not root; *still_root tells about a root login, where there is no one to
 * become. A false return means privileges may remain: the caller must stop. */
bool capture_drop_privileges(bool *still_root, char error[CAPTURE_ERROR_LEN]);

bool capture_set_filter(struct capture *cap, const char *expression, char error[CAPTURE_ERROR_LEN]);

/* Copies every packet delivered from now on to a new pcap file. */
bool capture_save_to(struct capture *cap, const char *path, char error[CAPTURE_ERROR_LEN]);

/* Flushes the file of capture_save_to, if any, and reports write errors. */
bool capture_finish_save(struct capture *cap, char error[CAPTURE_ERROR_LEN]);

/* False when the count does not exist, as when reading a file. */
bool capture_dropped(struct capture *cap, unsigned *dropped);

bool capture_list_interfaces(capture_interface_handler handler, void *user,
                             char error[CAPTURE_ERROR_LEN]);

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
