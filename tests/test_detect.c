#include "detect.h"

#include <string.h>

#include "test.h"

#define SECOND INT64_C(1000000)

static struct scan_alert alert;

static struct detector *make_detector(unsigned ports)
{
    struct detect_config config = {
        .ports = ports, .window_us = 10 * SECOND, .seed = {.k0 = 1, .k1 = 2}};
    struct detector *detector = detector_create(&config);
    CHECK(detector != NULL);
    return detector;
}

static struct packet make_tcp(uint32_t src, uint32_t dst, uint16_t port, uint8_t flags)
{
    struct packet pkt = {.network = LAYER_IPV4, .transport = LAYER_TCP, .dst_port = port};
    pkt.ip.src.version = pkt.ip.dst.version = 4;
    for (unsigned i = 0; i < 4; i++) {
        pkt.ip.src.bytes[i] = (uint8_t)(src >> (24 - 8 * i));
        pkt.ip.dst.bytes[i] = (uint8_t)(dst >> (24 - 8 * i));
    }
    pkt.l4.tcp.flags = flags;
    return pkt;
}

static bool syn(struct detector *d, uint32_t src, uint32_t dst, uint16_t port, int64_t ts)
{
    struct packet pkt = make_tcp(src, dst, port, TCP_SYN);
    return detector_add(d, &pkt, ts, &alert);
}

/* Sends n ports, `step` apart in time. Returns how many alerts came out. */
static unsigned scan(struct detector *d, unsigned n, int64_t start, int64_t step)
{
    unsigned alerts = 0;
    for (unsigned i = 0; i < n; i++)
        alerts += syn(d, 1, 2, (uint16_t)(1000 + i), start + i * step);
    return alerts;
}

static void test_exact_threshold(void)
{
    struct detector *d = make_detector(20);
    CHECK(scan(d, 19, 0, 1000) == 0);
    CHECK(syn(d, 1, 2, 9999, 50000));
    CHECK(alert.ports == 20 && alert.first_us == 0 && alert.last_us == 50000);
    CHECK(alert.src.bytes[3] == 1 && alert.dst.bytes[3] == 2);
    detector_destroy(d);

    d = make_detector(1);
    CHECK(syn(d, 1, 2, 80, 0));
    detector_destroy(d);
}

static void test_exact_window(void)
{
    struct detector *d = make_detector(3);
    CHECK(!syn(d, 1, 2, 1, 0) && !syn(d, 1, 2, 2, SECOND));
    CHECK(syn(d, 1, 2, 3, 10 * SECOND)); /* the first is exactly one window old: counts */
    detector_destroy(d);

    d = make_detector(3);
    CHECK(!syn(d, 1, 2, 1, 0) && !syn(d, 1, 2, 2, SECOND));
    CHECK(!syn(d, 1, 2, 3, 10 * SECOND + 1)); /* one microsecond later it does not */
    CHECK(syn(d, 1, 2, 4, 10 * SECOND + 2));  /* the window slides: 2, 3 and 4 */
    detector_destroy(d);
}

static void test_repeated_ports_count_once(void)
{
    struct detector *d = make_detector(3);
    for (int64_t i = 0; i < 1000; i++)
        CHECK(!syn(d, 1, 2, i % 2 == 0 ? 80 : 443, i));
    CHECK(syn(d, 1, 2, 22, 1000));
    detector_destroy(d);
}

static void test_one_alert_per_window(void)
{
    struct detector *d = make_detector(20);
    CHECK(scan(d, 2000, 0, 1000) == 1);           /* 2 s of scan */
    CHECK(scan(d, 2000, 11 * SECOND, 1000) == 1); /* next window: one more */
    detector_destroy(d);
}

static void test_only_syn_without_ack(void)
{
    static const uint8_t flags[] = {TCP_SYN | TCP_ACK, TCP_ACK, TCP_FIN, TCP_RST, 0};
    struct detector *d = make_detector(2);
    for (uint16_t i = 0; i < 100; i++) {
        struct packet pkt = make_tcp(1, 2, i, flags[i % sizeof flags]);
        CHECK(!detector_add(d, &pkt, i, &alert));
    }
    struct packet udp = make_tcp(1, 2, 200, TCP_SYN);
    udp.transport = LAYER_UDP;
    CHECK(!detector_add(d, &udp, 0, &alert));
    udp.dst_port = 201;
    CHECK(!detector_add(d, &udp, 0, &alert));
    detector_destroy(d);
}

static void test_pairs_are_independent(void)
{
    struct detector *d = make_detector(3);
    CHECK(!syn(d, 1, 2, 1, 0) && !syn(d, 1, 2, 2, 0));
    CHECK(!syn(d, 1, 3, 3, 0)); /* another destination */
    CHECK(!syn(d, 4, 2, 3, 0)); /* another source */
    CHECK(!syn(d, 2, 1, 3, 0)); /* the opposite direction */
    CHECK(syn(d, 1, 2, 3, 0));
    detector_destroy(d);
}

static void test_out_of_order_timestamps(void)
{
    struct detector *d = make_detector(3);
    CHECK(!syn(d, 1, 2, 1, 5 * SECOND) && !syn(d, 1, 2, 2, 0));
    CHECK(syn(d, 1, 2, 3, 3 * SECOND));
    CHECK(alert.first_us <= alert.last_us);
    detector_destroy(d);
}

/* A flood of forged sources reuses slots, and detection still works after it. */
static void test_flood_is_bounded(void)
{
    struct detector *d = make_detector(3);
    unsigned alerts = 0;
    for (uint32_t i = 0; i < 20 * DETECT_MAX_PAIRS; i++)
        alerts += syn(d, 1000 + i, 2, (uint16_t)i, 0);
    CHECK(alerts == 0);
    CHECK(scan(d, 3, 0, 1) == 1);
    detector_destroy(d);
    detector_destroy(NULL);
}

int main(void)
{
    test_exact_threshold();
    test_exact_window();
    test_repeated_ports_count_once();
    test_one_alert_per_window();
    test_only_syn_without_ack();
    test_pairs_are_independent();
    test_out_of_order_timestamps();
    test_flood_is_bounded();
    return test_report("detect");
}
