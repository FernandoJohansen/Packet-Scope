/* Port scan detector: one source sending SYN to many ports of one destination. */
#ifndef PKTSCOPE_DETECT_H
#define PKTSCOPE_DETECT_H

#include <stdbool.h>
#include <stdint.h>

#include "decode.h"
#include "siphash.h"

/* Upper bounds for the tunables: together with DETECT_MAX_PAIRS they cap memory. */
#define DETECT_MAX_PORTS 1024
#define DETECT_MAX_WINDOW_S 3600

/* Pairs live in sets of a fixed number of slots, like a CPU cache. */
#define DETECT_SETS 1024
#define DETECT_WAYS 8
#define DETECT_MAX_PAIRS (DETECT_SETS * DETECT_WAYS)

struct detect_config {
    unsigned ports; /* distinct ports that trigger an alert, 1 to DETECT_MAX_PORTS */
    int64_t window_us;
    struct siphash_key seed;
};

struct scan_alert {
    struct ip_addr src;
    struct ip_addr dst;
    unsigned ports;
    int64_t first_us; /* oldest SYN that counted */
    int64_t last_us;  /* the one that triggered the alert */
};

struct detector;

/* Allocates everything the detector will ever use. NULL when out of memory. */
struct detector *detector_create(const struct detect_config *config);

/* Returns true and fills *alert when this packet completes a scan. After that,
 * the same pair stays silent for one window. */
bool detector_add(struct detector *detector, const struct packet *pkt, int64_t ts_us,
                  struct scan_alert *alert);

void detector_destroy(struct detector *detector);

#endif
