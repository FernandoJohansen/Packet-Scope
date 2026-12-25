#include "flow.h"

#include <string.h>

#include "test.h"

#define SECOND INT64_C(1000000)

/* What the end handler saw. */
struct log {
    unsigned count;
    unsigned by_reason[4];
    uint16_t last_port;
    struct flow last;
    uint64_t packets;
};

static void on_end(void *user, const struct flow *flow, enum flow_end reason)
{
    struct log *log = user;
    log->count++;
    log->by_reason[reason]++;
    log->last_port = flow->client.port;
    log->last = *flow;
    log->packets += flow->from_client.packets + flow->from_server.packets;
}

static struct flow_table *make_table_with(size_t max_flows, size_t max_buckets, struct log *log)
{
    struct flow_config config = {.max_flows = max_flows,
                                 .max_buckets = max_buckets,
                                 .idle_us = 60 * SECOND,
                                 .seed = {.k0 = 1, .k1 = 2}};
    memset(log, 0, sizeof *log);
    struct flow_table *table = flow_table_create(&config, on_end, log);
    CHECK(table != NULL);
    return table;
}

static struct flow_table *make_table(size_t max_flows, struct log *log)
{
    return make_table_with(max_flows, FLOW_DEFAULT_MAX_BUCKETS, log);
}

/* Host 1 is the client and host 2 is the server. */
static struct packet make_packet(enum layer transport, uint8_t src_host, uint16_t src_port,
                                 uint8_t dst_host, uint16_t dst_port, uint8_t flags)
{
    struct packet pkt = {.network = LAYER_IPV4, .transport = transport};
    pkt.ip.src = (struct ip_addr){.version = 4, .bytes = {192, 0, 2, src_host}};
    pkt.ip.dst = (struct ip_addr){.version = 4, .bytes = {192, 0, 2, dst_host}};
    pkt.ip.protocol = transport == LAYER_TCP ? IP_PROTO_TCP : IP_PROTO_UDP;
    pkt.src_port = src_port;
    pkt.dst_port = dst_port;
    pkt.l4.tcp.flags = flags;
    return pkt;
}

static void add_udp(struct flow_table *table, uint16_t port, int64_t ts)
{
    struct packet pkt = make_packet(LAYER_UDP, 1, port, 2, 53, 0);
    CHECK(flow_table_add(table, &pkt, ts, 100));
}

static void add_tcp(struct flow_table *table, bool from_client, uint8_t flags)
{
    struct packet pkt = from_client ? make_packet(LAYER_TCP, 1, 4000, 2, 80, flags)
                                    : make_packet(LAYER_TCP, 2, 80, 1, 4000, flags);
    CHECK(flow_table_add(table, &pkt, 0, 100));
}

/* Reference vectors from the SipHash authors: key 00..0f, input 00 01 02... */
static void test_siphash_vectors(void)
{
    const struct siphash_key key = {.k0 = 0x0706050403020100U, .k1 = 0x0f0e0d0c0b0a0908U};
    uint8_t input[15];
    for (size_t i = 0; i < sizeof input; i++)
        input[i] = (uint8_t)i;
    CHECK(siphash(&key, input, 0) == 0x726fdb47dd0e0e31U);
    CHECK(siphash(&key, input, 15) == 0xa129ca6149be45e5U);
}

static void test_both_directions_share_a_flow(void)
{
    struct log log;
    struct flow_table *table = make_table(10, &log);
    struct packet out = make_packet(LAYER_UDP, 1, 4000, 2, 53, 0);
    struct packet in = make_packet(LAYER_UDP, 2, 53, 1, 4000, 0);
    CHECK(flow_table_add(table, &out, 5, 100));
    CHECK(flow_table_add(table, &in, 9, 300));
    CHECK(flow_table_add(table, &in, 7, 300));
    CHECK(flow_table_count(table) == 1);
    flow_table_finish(table);
    CHECK(log.count == 1 && log.last.client.port == 4000);
    CHECK(log.last.from_client.packets == 1 && log.last.from_client.bytes == 100);
    CHECK(log.last.from_server.packets == 2 && log.last.from_server.bytes == 600);
    CHECK(log.last.first_us == 5 && log.last.last_us == 9);
    flow_table_destroy(table);
}

static void test_each_field_matters(void)
{
    struct log log;
    struct flow_table *table = make_table(10, &log);
    struct packet packets[] = {
        make_packet(LAYER_UDP, 1, 4000, 2, 53, 0), make_packet(LAYER_UDP, 3, 4000, 2, 53, 0),
        make_packet(LAYER_UDP, 1, 4000, 3, 53, 0), make_packet(LAYER_UDP, 1, 4001, 2, 53, 0),
        make_packet(LAYER_UDP, 1, 4000, 2, 54, 0), make_packet(LAYER_TCP, 1, 4000, 2, 53, TCP_SYN),
        make_packet(LAYER_UDP, 1, 53, 2, 4000, 0), /* ports swapped, addresses not */
    };
    size_t n = sizeof packets / sizeof packets[0];
    for (size_t i = 0; i < n; i++)
        CHECK(flow_table_add(table, &packets[i], 0, 1));
    CHECK(flow_table_count(table) == n);
    flow_table_destroy(table);
}

/* A single bucket puts every flow in the same chain. Refreshing some of them
 * makes evictions remove entries from the head, the middle and the tail. */
static void test_forced_collisions(void)
{
    enum { FLOWS = 50 };
    struct log log;
    struct flow_table *table = make_table_with(FLOWS, 1, &log);
    for (uint16_t port = 1; port <= FLOWS; port++)
        add_udp(table, port, 0);
    for (uint16_t port = 1; port <= FLOWS; port += 3)
        add_udp(table, port, 1);
    CHECK(flow_table_buckets(table) == 1 && flow_table_count(table) == FLOWS);
    for (uint16_t port = 101; port < 101 + FLOWS; port++)
        add_udp(table, port, 2);
    CHECK(log.count == FLOWS && log.last_port == 49); /* the last one refreshed */
    CHECK(flow_table_count(table) == FLOWS && log.packets == FLOWS + 17);
    flow_table_finish(table);
    CHECK(log.count == 2 * FLOWS && flow_table_count(table) == 0);
    flow_table_destroy(table);
}

static void test_resize(void)
{
    enum { FLOWS = 5000 };
    struct log log;
    struct flow_table *table = make_table(FLOWS, &log);
    size_t before = flow_table_buckets(table);
    for (int round = 0; round < 2; round++) {
        for (unsigned i = 0; i < FLOWS; i++)
            add_udp(table, (uint16_t)(10000 + i), 0);
    }
    CHECK(flow_table_count(table) == FLOWS); /* round 2 found every flow again */
    CHECK(before < FLOWS && flow_table_buckets(table) >= FLOWS);
    flow_table_finish(table);
    CHECK(log.count == FLOWS && log.packets == 2 * FLOWS);
    CHECK(flow_table_count(table) == 0);
    flow_table_destroy(table);
}

static void test_expiration_uses_packet_time(void)
{
    struct log log;
    struct flow_table *table = make_table(10, &log);
    add_udp(table, 1, 0);
    add_udp(table, 2, 30 * SECOND);
    add_udp(table, 3, 60 * SECOND); /* flow 1 idle for exactly the limit: stays */
    CHECK(log.count == 0);
    add_udp(table, 3, 60 * SECOND + 1);
    CHECK(log.count == 1 && log.last_port == 1 && log.by_reason[FLOW_END_IDLE] == 1);
    add_udp(table, 4, 0); /* late packet: the clock must not go back, nor expire others */
    CHECK(log.count == 1 && flow_table_count(table) == 3);
    flow_table_destroy(table);
}

/* A late packet opens a flow now, whatever its own timestamp says: the next
 * packet on time must not find it a hundred seconds idle. */
static void test_late_packet_is_not_born_idle(void)
{
    struct log log;
    struct flow_table *table = make_table(10, &log);
    add_udp(table, 1, 100 * SECOND);
    add_udp(table, 2, 0);
    add_udp(table, 1, 101 * SECOND);
    add_udp(table, 1, 102 * SECOND); /* flow 2 is now the oldest in the list */
    CHECK(log.count == 0 && flow_table_count(table) == 2);
    flow_table_destroy(table);
}

static void test_limit_evicts_least_recently_used(void)
{
    struct log log;
    struct flow_table *table = make_table(3, &log);
    add_udp(table, 1, 0);
    add_udp(table, 2, 1);
    add_udp(table, 3, 2);
    add_udp(table, 1, 3); /* refreshed: 2 is now the oldest */
    CHECK(log.count == 0);
    add_udp(table, 4, 4);
    CHECK(flow_table_count(table) == 3);
    CHECK(log.count == 1 && log.last_port == 2 && log.by_reason[FLOW_END_EVICTED] == 1);
    flow_table_destroy(table);

    table = make_table(1, &log);
    for (uint16_t port = 1; port <= 100; port++)
        add_udp(table, port, port);
    CHECK(flow_table_count(table) == 1 && log.count == 99);
    flow_table_destroy(table);
}

struct step {
    bool from_client;
    uint8_t flags;
};

static enum flow_state state_after(const struct step *steps, size_t n)
{
    struct log log;
    struct flow_table *table = make_table(10, &log);
    for (size_t i = 0; i < n; i++)
        add_tcp(table, steps[i].from_client, steps[i].flags);
    flow_table_finish(table);
    CHECK(log.count == 1 && log.last.client.port == 4000);
    flow_table_destroy(table);
    return log.last.state;
}

static void test_tcp_states(void)
{
    const struct step full[] = {
        {true, TCP_SYN},           {false, TCP_SYN | TCP_ACK}, {true, TCP_ACK},
        {true, TCP_FIN | TCP_ACK}, {false, TCP_FIN | TCP_ACK}, {true, TCP_ACK}};
    CHECK(state_after(full, 1) == FLOW_SYN_SENT);
    CHECK(state_after(full, 2) == FLOW_SYN_RECEIVED);
    CHECK(state_after(full, 3) == FLOW_ESTABLISHED);
    CHECK(state_after(full, 4) == FLOW_CLOSING);
    CHECK(state_after(full, 5) == FLOW_CLOSED);
    CHECK(state_after(full, 6) == FLOW_CLOSED);
    CHECK(state_after(full + 1, 1) == FLOW_SYN_RECEIVED); /* the sender is the server */
    CHECK(state_after(full + 2, 1) == FLOW_ESTABLISHED);

    const struct step refused[] = {{true, TCP_SYN}, {false, TCP_RST | TCP_ACK}};
    CHECK(state_after(refused, 2) == FLOW_RESET);
    const struct step repeated_fin[] = {{true, TCP_FIN | TCP_ACK}, {true, TCP_FIN | TCP_ACK}};
    CHECK(state_after(repeated_fin, 2) == FLOW_CLOSING);
}

static void test_port_reuse(void)
{
    struct log log;
    struct flow_table *table = make_table(10, &log);
    add_tcp(table, true, TCP_SYN);
    add_tcp(table, true, TCP_SYN); /* a retransmission is not a new connection */
    CHECK(log.count == 0);
    add_tcp(table, false, TCP_RST | TCP_ACK);
    add_tcp(table, true, TCP_SYN);
    CHECK(log.count == 1 && log.by_reason[FLOW_END_REUSED] == 1 && log.packets == 3);
    CHECK(flow_table_count(table) == 1);
    flow_table_destroy(table);
}

static void test_ignores_other_packets(void)
{
    struct log log;
    struct flow_table *table = make_table(10, &log);
    struct packet icmp = make_packet(LAYER_ICMP, 1, 0, 2, 0, 0);
    struct packet fragment = make_packet(LAYER_NONE, 1, 0, 2, 0, 0);
    CHECK(flow_table_add(table, &icmp, 0, 1) && flow_table_add(table, &fragment, 0, 1));
    CHECK(flow_table_count(table) == 0);
    flow_table_destroy(table);
    flow_table_destroy(NULL);
}

int main(void)
{
    test_siphash_vectors();
    test_both_directions_share_a_flow();
    test_each_field_matters();
    test_forced_collisions();
    test_resize();
    test_expiration_uses_packet_time();
    test_late_packet_is_not_born_idle();
    test_limit_evicts_least_recently_used();
    test_tcp_states();
    test_port_reuse();
    test_ignores_other_packets();
    return test_report("flow");
}
