#include "detect.h"

#include <stdlib.h>
#include <string.h>

struct port_seen {
    int64_t last_us;
    uint16_t port;
};

struct pair {
    struct ip_addr src;
    struct ip_addr dst;
    uint64_t used;        /* detector counter at the last SYN; 0 means a free slot */
    int64_t clock_us;     /* highest timestamp of the pair: never goes back */
    int64_t silent_until; /* no alert up to this time; valid when `alerted` */
    bool alerted;
    unsigned port_count;
};

struct detector {
    struct detect_config config;
    uint64_t counter;
    struct pair pairs[DETECT_MAX_PAIRS];
    /* config.ports entries for each pair, in one block. The kernel only backs the
     * pages that get used, so a large --scan-ports costs little until needed. */
    struct port_seen *ports;
};

struct detector *detector_create(const struct detect_config *config)
{
    struct detector *detector = calloc(1, sizeof *detector);
    if (detector == NULL)
        return NULL;
    detector->ports = calloc((size_t)DETECT_MAX_PAIRS * config->ports, sizeof(struct port_seen));
    if (detector->ports == NULL) {
        free(detector);
        return NULL;
    }
    detector->config = *config;
    return detector;
}

void detector_destroy(struct detector *detector)
{
    if (detector == NULL)
        return;
    free(detector->ports);
    free(detector);
}

static bool same_addr(const struct ip_addr *a, const struct ip_addr *b)
{
    return a->version == b->version && memcmp(a->bytes, b->bytes, IPV6_LEN) == 0;
}

static struct pair *set_of(struct detector *detector, const struct ip_addr *src,
                           const struct ip_addr *dst)
{
    uint8_t key[2 * IPV6_LEN + 1];
    memcpy(key, src->bytes, IPV6_LEN);
    memcpy(key + IPV6_LEN, dst->bytes, IPV6_LEN);
    key[2 * IPV6_LEN] = src->version;
    uint64_t hash = siphash(&detector->config.seed, key, sizeof key);
    return &detector->pairs[(hash % DETECT_SETS) * DETECT_WAYS];
}

/* Finds the pair, or gives it the least recently used slot of its set. */
static struct pair *get_pair(struct detector *detector, const struct ip_addr *src,
                             const struct ip_addr *dst)
{
    struct pair *set = set_of(detector, src, dst);
    struct pair *victim = &set[0];
    for (unsigned i = 0; i < DETECT_WAYS; i++) {
        if (set[i].used != 0 && same_addr(&set[i].src, src) && same_addr(&set[i].dst, dst))
            return &set[i];
        if (set[i].used < victim->used)
            victim = &set[i];
    }
    *victim = (struct pair){.src = *src, .dst = *dst};
    return victim;
}

static void forget_old_ports(struct pair *pair, struct port_seen *ports, int64_t window_us)
{
    unsigned kept = 0;
    for (unsigned i = 0; i < pair->port_count; i++) {
        if (pair->clock_us - ports[i].last_us <= window_us)
            ports[kept++] = ports[i];
    }
    pair->port_count = kept;
}

/* There is always room: reaching config.ports entries empties the list. */
static void remember_port(struct pair *pair, struct port_seen *ports, uint16_t port)
{
    for (unsigned i = 0; i < pair->port_count; i++) {
        if (ports[i].port == port) {
            ports[i].last_us = pair->clock_us;
            return;
        }
    }
    ports[pair->port_count++] = (struct port_seen){.port = port, .last_us = pair->clock_us};
}

static int64_t oldest_time(const struct pair *pair, const struct port_seen *ports)
{
    int64_t oldest = pair->clock_us;
    for (unsigned i = 0; i < pair->port_count; i++) {
        if (ports[i].last_us < oldest)
            oldest = ports[i].last_us;
    }
    return oldest;
}

bool detector_add(struct detector *detector, const struct packet *pkt, int64_t ts_us,
                  struct scan_alert *alert)
{
    if (pkt->transport != LAYER_TCP || (pkt->l4.tcp.flags & (TCP_SYN | TCP_ACK)) != TCP_SYN)
        return false;

    struct pair *pair = get_pair(detector, &pkt->ip.src, &pkt->ip.dst);
    struct port_seen *ports =
        detector->ports + (size_t)(pair - detector->pairs) * detector->config.ports;
    pair->used = ++detector->counter;
    if (ts_us > pair->clock_us)
        pair->clock_us = ts_us;
    if (pair->alerted && pair->clock_us <= pair->silent_until)
        return false;

    forget_old_ports(pair, ports, detector->config.window_us);
    remember_port(pair, ports, pkt->dst_port);
    if (pair->port_count < detector->config.ports)
        return false;

    *alert = (struct scan_alert){
        .src = pair->src,
        .dst = pair->dst,
        .ports = pair->port_count,
        .first_us = oldest_time(pair, ports),
        .last_us = pair->clock_us,
    };
    pair->port_count = 0;
    pair->alerted = true;
    pair->silent_until = pair->clock_us + detector->config.window_us;
    return true;
}
