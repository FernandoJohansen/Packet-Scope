#include "flow.h"

#include <stdlib.h>
#include <string.h>

enum {
    INITIAL_BUCKETS = 64, /* always a power of two, so that a mask replaces the modulo */
    ENDPOINT_LEN = 1 + IPV6_LEN + 2,
    KEY_LEN = 2 * ENDPOINT_LEN + 1,
};

/* The normalized 5-tuple as plain bytes: no padding, so it can be hashed and
 * compared as a block. The lower endpoint goes first, whoever the sender is. */
struct flow_key {
    uint8_t bytes[KEY_LEN];
};

struct entry {
    struct flow flow; /* first member: what the handler sees */
    struct flow_key key;
    uint64_t hash;      /* kept so that resizing does not hash again */
    int64_t touched_us; /* table clock at the last packet */
    bool client_fin;
    bool server_fin;
    struct entry *chain; /* next in the bucket */
    /* All entries, from least to most recently used. */
    struct entry *older;
    struct entry *newer;
};

struct flow_table {
    struct flow_config config;
    flow_end_handler on_end;
    void *user;
    struct entry **buckets;
    size_t bucket_count;
    size_t count;
    struct entry *oldest;
    struct entry *newest;
    /* The highest timestamp so far. Packets may come out of order; a clock that
     * never goes back keeps the list sorted by touched_us. */
    int64_t clock_us;
};

struct flow_table *flow_table_create(const struct flow_config *config, flow_end_handler on_end,
                                     void *user)
{
    struct flow_table *table = calloc(1, sizeof *table);
    if (table == NULL)
        return NULL;
    table->bucket_count =
        config->max_buckets < INITIAL_BUCKETS ? config->max_buckets : INITIAL_BUCKETS;
    table->buckets = calloc(table->bucket_count, sizeof(struct entry *));
    if (table->buckets == NULL) {
        free(table);
        return NULL;
    }
    table->config = *config;
    table->on_end = on_end;
    table->user = user;
    return table;
}

/* ---- key ---- */

static void pack_endpoint(uint8_t out[ENDPOINT_LEN], const struct flow_endpoint *endpoint)
{
    out[0] = endpoint->addr.version;
    memcpy(out + 1, endpoint->addr.bytes, IPV6_LEN);
    out[1 + IPV6_LEN] = (uint8_t)(endpoint->port >> 8);
    out[2 + IPV6_LEN] = (uint8_t)endpoint->port;
}

static struct flow_key make_key(const struct flow_endpoint *a, const struct flow_endpoint *b,
                                uint8_t protocol)
{
    uint8_t packed_a[ENDPOINT_LEN];
    uint8_t packed_b[ENDPOINT_LEN];
    struct flow_key key;
    pack_endpoint(packed_a, a);
    pack_endpoint(packed_b, b);
    bool a_first = memcmp(packed_a, packed_b, ENDPOINT_LEN) <= 0;
    memcpy(key.bytes, a_first ? packed_a : packed_b, ENDPOINT_LEN);
    memcpy(key.bytes + ENDPOINT_LEN, a_first ? packed_b : packed_a, ENDPOINT_LEN);
    key.bytes[KEY_LEN - 1] = protocol;
    return key;
}

static bool same_endpoint(const struct flow_endpoint *a, const struct flow_endpoint *b)
{
    return a->port == b->port && a->addr.version == b->addr.version &&
           memcmp(a->addr.bytes, b->addr.bytes, IPV6_LEN) == 0;
}

/* ---- usage list ---- */

static void unlink_usage(struct flow_table *table, struct entry *e)
{
    if (e->older != NULL)
        e->older->newer = e->newer;
    else
        table->oldest = e->newer;
    if (e->newer != NULL)
        e->newer->older = e->older;
    else
        table->newest = e->older;
}

static void append_usage(struct flow_table *table, struct entry *e)
{
    e->older = table->newest;
    e->newer = NULL;
    if (table->newest != NULL)
        table->newest->newer = e;
    else
        table->oldest = e;
    table->newest = e;
}

/* ---- buckets ---- */

static struct entry **bucket_of(struct flow_table *table, uint64_t hash)
{
    return &table->buckets[hash & (table->bucket_count - 1)];
}

static struct entry *find(struct flow_table *table, const struct flow_key *key, uint64_t hash)
{
    for (struct entry *e = *bucket_of(table, hash); e != NULL; e = e->chain) {
        if (e->hash == hash && memcmp(e->key.bytes, key->bytes, KEY_LEN) == 0)
            return e;
    }
    return NULL;
}

/* Doubles the bucket array when there is more than one entry per bucket. Without
 * memory for that, the table goes on: slower, but correct. */
static void grow_if_crowded(struct flow_table *table)
{
    if (table->count <= table->bucket_count || table->bucket_count >= table->config.max_buckets)
        return;
    size_t new_count = table->bucket_count * 2;
    struct entry **new_buckets = calloc(new_count, sizeof(struct entry *));
    if (new_buckets == NULL)
        return;
    free(table->buckets);
    table->buckets = new_buckets;
    table->bucket_count = new_count;
    for (struct entry *e = table->oldest; e != NULL; e = e->newer) {
        struct entry **bucket = bucket_of(table, e->hash);
        e->chain = *bucket;
        *bucket = e;
    }
}

static void end_entry(struct flow_table *table, struct entry *e, enum flow_end reason)
{
    struct entry **link = bucket_of(table, e->hash);
    while (*link != e)
        link = &(*link)->chain;
    *link = e->chain;
    unlink_usage(table, e);
    table->count--;
    table->on_end(table->user, &e->flow, reason);
    free(e);
}

static void expire_idle(struct flow_table *table)
{
    while (table->oldest != NULL &&
           table->clock_us - table->oldest->touched_us > table->config.idle_us)
        end_entry(table, table->oldest, FLOW_END_IDLE);
}

/* ---- TCP state ---- */

static enum flow_state initial_state(const struct packet *pkt)
{
    if (pkt->transport != LAYER_TCP)
        return FLOW_UDP;
    switch (pkt->l4.tcp.flags & (TCP_SYN | TCP_ACK)) {
    case TCP_SYN:
        return FLOW_SYN_SENT;
    case TCP_SYN | TCP_ACK:
        return FLOW_SYN_RECEIVED;
    default:
        return FLOW_ESTABLISHED;
    }
}

/* Follows the connection by flags alone. Sequence numbers are not checked, so a
 * forged RST changes the state shown here even if the real peer ignores it. */
static void advance_state(struct entry *e, uint8_t flags, bool from_client)
{
    struct flow *flow = &e->flow;
    if (flow->state == FLOW_RESET)
        return;
    if (flags & TCP_RST) {
        flow->state = FLOW_RESET;
        return;
    }
    if (flags & TCP_FIN) {
        if (from_client)
            e->client_fin = true;
        else
            e->server_fin = true;
    }
    if (e->client_fin && e->server_fin)
        flow->state = FLOW_CLOSED;
    else if (e->client_fin || e->server_fin)
        flow->state = FLOW_CLOSING;
    else if (flow->state == FLOW_SYN_SENT && !from_client && (flags & TCP_SYN) && (flags & TCP_ACK))
        flow->state = FLOW_SYN_RECEIVED;
    else if (flow->state == FLOW_SYN_RECEIVED && (flags & TCP_ACK) && !(flags & TCP_SYN))
        flow->state = FLOW_ESTABLISHED;
}

static bool is_finished(const struct flow *flow)
{
    return flow->state == FLOW_CLOSED || flow->state == FLOW_RESET;
}

static bool starts_connection(const struct packet *pkt)
{
    return pkt->transport == LAYER_TCP && (pkt->l4.tcp.flags & (TCP_SYN | TCP_ACK)) == TCP_SYN;
}

/* ---- public operations ---- */

static struct entry *insert(struct flow_table *table, const struct flow_key *key, uint64_t hash,
                            const struct flow *flow)
{
    if (table->count >= table->config.max_flows)
        end_entry(table, table->oldest, FLOW_END_EVICTED);
    struct entry *e = calloc(1, sizeof *e);
    if (e == NULL)
        return NULL;
    e->flow = *flow;
    e->key = *key;
    e->hash = hash;
    struct entry **bucket = bucket_of(table, hash);
    e->chain = *bucket;
    *bucket = e;
    append_usage(table, e);
    table->count++;
    grow_if_crowded(table);
    return e;
}

static struct flow new_flow(const struct packet *pkt, const struct flow_endpoint *sender,
                            int64_t ts_us)
{
    struct flow_endpoint receiver = {.addr = pkt->ip.dst, .port = pkt->dst_port};
    enum flow_state state = initial_state(pkt);
    bool answered_first = state == FLOW_SYN_RECEIVED; /* the SYN was not captured */
    return (struct flow){
        .client = answered_first ? receiver : *sender,
        .server = answered_first ? *sender : receiver,
        .protocol = pkt->ip.protocol,
        .state = state,
        .first_us = ts_us,
        .last_us = ts_us,
    };
}

static void account(struct entry *e, const struct packet *pkt, bool from_client, int64_t ts_us,
                    uint32_t wire_len)
{
    struct flow *flow = &e->flow;
    struct flow_counters *counters = from_client ? &flow->from_client : &flow->from_server;
    counters->packets++;
    counters->bytes += wire_len;
    if (ts_us < flow->first_us)
        flow->first_us = ts_us;
    if (ts_us > flow->last_us)
        flow->last_us = ts_us;
    if (pkt->transport == LAYER_TCP)
        advance_state(e, pkt->l4.tcp.flags, from_client);
}

bool flow_table_add(struct flow_table *table, const struct packet *pkt, int64_t ts_us,
                    uint32_t wire_len)
{
    if (pkt->transport != LAYER_TCP && pkt->transport != LAYER_UDP)
        return true;
    if (ts_us > table->clock_us)
        table->clock_us = ts_us;
    expire_idle(table);

    struct flow_endpoint sender = {.addr = pkt->ip.src, .port = pkt->src_port};
    struct flow fresh = new_flow(pkt, &sender, ts_us);
    struct flow_key key = make_key(&fresh.client, &fresh.server, fresh.protocol);
    uint64_t hash = siphash(&table->config.seed, key.bytes, KEY_LEN);

    struct entry *e = find(table, &key, hash);
    if (e != NULL && is_finished(&e->flow) && starts_connection(pkt)) {
        end_entry(table, e, FLOW_END_REUSED);
        e = NULL;
    }
    if (e == NULL)
        e = insert(table, &key, hash, &fresh);
    if (e == NULL)
        return false;

    account(e, pkt, same_endpoint(&e->flow.client, &sender), ts_us, wire_len);
    e->touched_us = table->clock_us;
    unlink_usage(table, e);
    append_usage(table, e);
    return true;
}

void flow_table_finish(struct flow_table *table)
{
    while (table->oldest != NULL)
        end_entry(table, table->oldest, FLOW_END_OF_CAPTURE);
}

void flow_table_destroy(struct flow_table *table)
{
    if (table == NULL)
        return;
    struct entry *e = table->oldest;
    while (e != NULL) {
        struct entry *next = e->newer;
        free(e);
        e = next;
    }
    free(table->buckets);
    free(table);
}

size_t flow_table_count(const struct flow_table *table)
{
    return table->count;
}

size_t flow_table_buckets(const struct flow_table *table)
{
    return table->bucket_count;
}
