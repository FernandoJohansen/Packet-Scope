/* Connection table: one entry per TCP or UDP 5-tuple, both directions together. */
#ifndef PKTSCOPE_FLOW_H
#define PKTSCOPE_FLOW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "decode.h"
#include "siphash.h"

#define FLOW_DEFAULT_MAX 65536
#define FLOW_DEFAULT_MAX_BUCKETS 65536
#define FLOW_DEFAULT_IDLE_US (INT64_C(300) * 1000000)

enum flow_state {
    FLOW_UDP,
    FLOW_SYN_SENT,
    FLOW_SYN_RECEIVED,
    FLOW_ESTABLISHED, /* also when the capture started after the handshake */
    FLOW_CLOSING,     /* one side sent FIN */
    FLOW_CLOSED,      /* both sides sent FIN */
    FLOW_RESET,
};

/* Why a flow left the table. */
enum flow_end {
    FLOW_END_OF_CAPTURE,
    FLOW_END_IDLE,
    FLOW_END_EVICTED, /* the table was full and this was the least recently used */
    FLOW_END_REUSED,  /* a new connection took over the ports of a finished one */
};

struct flow_endpoint {
    struct ip_addr addr;
    uint16_t port;
};

struct flow_counters {
    uint64_t packets;
    uint64_t bytes; /* whole frames, as seen on the wire */
};

struct flow {
    struct flow_endpoint client; /* who sent the first packet, unless it was a SYN+ACK */
    struct flow_endpoint server;
    uint8_t protocol;
    enum flow_state state;
    struct flow_counters from_client;
    struct flow_counters from_server;
    int64_t first_us;
    int64_t last_us;
};

struct flow_config {
    size_t max_flows;   /* at least 1 */
    size_t max_buckets; /* a power of two; with 1, every flow collides (for tests) */
    int64_t idle_us;
    struct siphash_key seed;
};

/* Called right before a flow is freed. */
typedef void (*flow_end_handler)(void *user, const struct flow *flow, enum flow_end reason);

struct flow_table;

/* NULL when out of memory. */
struct flow_table *flow_table_create(const struct flow_config *config, flow_end_handler on_end,
                                     void *user);

/* Accounts a TCP or UDP packet; ignores any other. First expires the flows that
 * are idle by the packet's own clock. False when out of memory. */
bool flow_table_add(struct flow_table *table, const struct packet *pkt, int64_t ts_us,
                    uint32_t wire_len);

/* Ends every remaining flow, from the least to the most recently active. Expired
 * and evicted flows leave in this same order, so the output never depends on the
 * random seed. */
void flow_table_finish(struct flow_table *table);

void flow_table_destroy(struct flow_table *table);

size_t flow_table_count(const struct flow_table *table);
size_t flow_table_buckets(const struct flow_table *table);

#endif
