#include "capture.h"

#include <stdio.h>
#include <stdlib.h>

#include <pcap/pcap.h>

struct capture {
    pcap_t *pcap;
    capture_handler handler;
    void *user;
};

/* Takes ownership of pcap, even on failure. */
static struct capture *wrap(pcap_t *pcap, char error[CAPTURE_ERROR_LEN])
{
    struct capture *cap = calloc(1, sizeof *cap);
    if (cap == NULL) {
        snprintf(error, CAPTURE_ERROR_LEN, "out of memory");
        pcap_close(pcap);
        return NULL;
    }
    cap->pcap = pcap;
    return cap;
}

struct capture *capture_open_file(const char *path, char error[CAPTURE_ERROR_LEN])
{
    char pcap_error[PCAP_ERRBUF_SIZE] = "";
    pcap_t *pcap = pcap_open_offline(path, pcap_error);
    if (pcap == NULL) {
        snprintf(error, CAPTURE_ERROR_LEN, "cannot read capture: %s", pcap_error);
        return NULL;
    }
    return wrap(pcap, error);
}

bool capture_link_type(const struct capture *cap, enum link_type *link,
                       char error[CAPTURE_ERROR_LEN])
{
    int dlt = pcap_datalink(cap->pcap);
    switch (dlt) {
    case DLT_EN10MB:
        *link = LINK_ETHERNET;
        return true;
    case DLT_LINUX_SLL:
        *link = LINK_SLL;
        return true;
    case DLT_LINUX_SLL2:
        *link = LINK_SLL2;
        return true;
    case DLT_RAW:
    case DLT_IPV4:
    case DLT_IPV6:
        *link = LINK_RAW_IP;
        return true;
    default: {
        const char *name = pcap_datalink_val_to_name(dlt);
        snprintf(error, CAPTURE_ERROR_LEN,
                 "unsupported link type %d (%s); supported: Ethernet, Linux cooked v1/v2, raw IP",
                 dlt, name != NULL ? name : "unknown");
        return false;
    }
    }
}

/* Timestamps come from the file, so they can be anything: clamp them to a range
 * where later additions and subtractions cannot overflow. */
static int64_t to_microseconds(struct timeval ts)
{
    const int64_t max_seconds = INT64_MAX / 1000000 / 4;
    int64_t seconds = ts.tv_sec;
    int64_t micros = ts.tv_usec;
    if (seconds < 0)
        seconds = 0;
    if (seconds > max_seconds)
        seconds = max_seconds;
    if (micros < 0 || micros > 999999)
        micros = 999999;
    return seconds * 1000000 + micros;
}

static void on_packet(u_char *user, const struct pcap_pkthdr *header, const u_char *data)
{
    struct capture *cap = (struct capture *)(void *)user;
    struct capture_packet raw = {
        .ts_us = to_microseconds(header->ts),
        .data = data,
        .caplen = header->caplen,
        .wire_len = header->len,
    };
    cap->handler(cap->user, &raw);
}

enum capture_end capture_run(struct capture *cap, int max_packets, capture_handler handler,
                             void *user, char error[CAPTURE_ERROR_LEN])
{
    cap->handler = handler;
    cap->user = user;
    int count = max_packets > 0 ? max_packets : -1;
    switch (pcap_loop(cap->pcap, count, on_packet, (u_char *)(void *)cap)) {
    case 0:
        return CAPTURE_FINISHED;
    case PCAP_ERROR_BREAK:
        return CAPTURE_INTERRUPTED;
    default:
        snprintf(error, CAPTURE_ERROR_LEN, "capture stopped: %s", pcap_geterr(cap->pcap));
        return CAPTURE_FAILED;
    }
}

void capture_break(struct capture *cap)
{
    pcap_breakloop(cap->pcap);
}

void capture_close(struct capture *cap)
{
    if (cap == NULL)
        return;
    pcap_close(cap->pcap);
    free(cap);
}
