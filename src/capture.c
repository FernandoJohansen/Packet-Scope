#include "capture.h"

#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <pcap/pcap.h>

#define SNAPLEN 262144      /* libpcap's own maximum: never cut a packet by choice */
#define READ_TIMEOUT_MS 100 /* how long the kernel may batch packets before delivery */

struct capture {
    pcap_t *pcap;
    pcap_dumper_t *dumper;
    bool live;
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

/* Tells the user how to fix the permission, with the path of this very binary. */
static void explain_permission(const char *interface, char error[CAPTURE_ERROR_LEN])
{
    char self[CAPTURE_ERROR_LEN / 2];
    ssize_t len = readlink("/proc/self/exe", self, sizeof self - 1);
    if (len < 0)
        len = 0;
    self[len] = '\0';
    snprintf(error, CAPTURE_ERROR_LEN,
             "no permission to capture on '%.64s'.\n"
             "Grant the capability once and run again without sudo:\n"
             "  sudo setcap cap_net_raw=eip %s",
             interface, len > 0 ? self : "./pktscope");
}

static bool configure_and_activate(pcap_t *pcap, const char *interface,
                                   char warning[CAPTURE_ERROR_LEN], char error[CAPTURE_ERROR_LEN])
{
    /* These setters fail only on an already activated handle. Promiscuous mode
     * stays off: the tool watches this machine's traffic, not its neighbors'. */
    if (pcap_set_snaplen(pcap, SNAPLEN) != 0 || pcap_set_promisc(pcap, 0) != 0 ||
        pcap_set_timeout(pcap, READ_TIMEOUT_MS) != 0) {
        snprintf(error, CAPTURE_ERROR_LEN, "cannot configure the capture");
        return false;
    }
    int status = pcap_activate(pcap);
    if (status == PCAP_ERROR_PERM_DENIED || status == PCAP_ERROR_PROMISC_PERM_DENIED) {
        explain_permission(interface, error);
        return false;
    }
    const char *detail = pcap_geterr(pcap);
    if (status < 0) {
        snprintf(error, CAPTURE_ERROR_LEN, "cannot capture on '%.64s': %s%s%s", interface,
                 pcap_statustostr(status), detail[0] != '\0' ? ": " : "", detail);
        return false;
    }
    if (status > 0)
        snprintf(warning, CAPTURE_ERROR_LEN, "%s%s%s", pcap_statustostr(status),
                 detail[0] != '\0' ? ": " : "", detail);
    return true;
}

struct capture *capture_open_live(const char *interface, char warning[CAPTURE_ERROR_LEN],
                                  char error[CAPTURE_ERROR_LEN])
{
    char pcap_error[PCAP_ERRBUF_SIZE] = "";
    warning[0] = '\0';
    pcap_t *pcap = pcap_create(interface, pcap_error);
    if (pcap == NULL) {
        snprintf(error, CAPTURE_ERROR_LEN, "cannot open '%.64s': %s", interface, pcap_error);
        return NULL;
    }
    if (!configure_and_activate(pcap, interface, warning, error)) {
        pcap_close(pcap);
        return NULL;
    }
    struct capture *cap = wrap(pcap, error);
    if (cap != NULL)
        cap->live = true;
    return cap;
}

/* Accepts only a plain decimal id other than 0. */
static bool parse_id(const char *text, unsigned long *id)
{
    if (text == NULL || text[0] < '0' || text[0] > '9')
        return false;
    char *end = NULL;
    errno = 0;
    *id = strtoul(text, &end, 10);
    return errno == 0 && *end == '\0' && *id > 0 && *id < UINT_MAX;
}

bool capture_drop_privileges(bool *still_root, char error[CAPTURE_ERROR_LEN])
{
    *still_root = false;
    if (geteuid() != 0)
        return true;

    const char *uid_text = getenv("SUDO_UID");
    const char *gid_text = getenv("SUDO_GID");
    if (uid_text == NULL && gid_text == NULL) {
        *still_root = true;
        return true;
    }
    unsigned long uid = 0;
    unsigned long gid = 0;
    if (!parse_id(uid_text, &uid) || !parse_id(gid_text, &gid)) {
        snprintf(error, CAPTURE_ERROR_LEN, "cannot drop privileges: bad SUDO_UID or SUDO_GID");
        return false;
    }
    /* Groups go first: after setuid there is no permission left to change them. */
    gid_t group = (gid_t)gid;
    if (setgroups(1, &group) != 0 || setgid(group) != 0 || setuid((uid_t)uid) != 0) {
        snprintf(error, CAPTURE_ERROR_LEN, "cannot drop privileges: %s", strerror(errno));
        return false;
    }
    /* Trust, but verify: the way back must be closed. */
    if (setuid(0) == 0 || setgid(0) == 0 || geteuid() != (uid_t)uid || getegid() != group) {
        snprintf(error, CAPTURE_ERROR_LEN, "cannot drop privileges: root can be regained");
        return false;
    }
    return true;
}

bool capture_set_filter(struct capture *cap, const char *expression, char error[CAPTURE_ERROR_LEN])
{
    struct bpf_program program;
    if (pcap_compile(cap->pcap, &program, expression, 1, PCAP_NETMASK_UNKNOWN) != 0) {
        snprintf(error, CAPTURE_ERROR_LEN, "bad filter: %s", pcap_geterr(cap->pcap));
        return false;
    }
    bool ok = pcap_setfilter(cap->pcap, &program) == 0;
    if (!ok)
        snprintf(error, CAPTURE_ERROR_LEN, "cannot apply filter: %s", pcap_geterr(cap->pcap));
    pcap_freecode(&program);
    return ok;
}

/* Opening the output truncates it: with the input's own path, that would destroy
 * the capture before it is read. Compares inodes, so links are caught too. */
static bool is_input_file(const struct capture *cap, const char *path)
{
    FILE *input = cap->live ? NULL : pcap_file(cap->pcap);
    struct stat in;
    struct stat out;
    return input != NULL && fstat(fileno(input), &in) == 0 && stat(path, &out) == 0 &&
           in.st_dev == out.st_dev && in.st_ino == out.st_ino;
}

bool capture_save_to(struct capture *cap, const char *path, char error[CAPTURE_ERROR_LEN])
{
    if (is_input_file(cap, path)) {
        snprintf(error, CAPTURE_ERROR_LEN, "-w would overwrite the file being read");
        return false;
    }
    cap->dumper = pcap_dump_open(cap->pcap, path);
    if (cap->dumper == NULL)
        snprintf(error, CAPTURE_ERROR_LEN, "cannot write capture: %s", pcap_geterr(cap->pcap));
    return cap->dumper != NULL;
}

bool capture_finish_save(struct capture *cap, char error[CAPTURE_ERROR_LEN])
{
    if (cap->dumper == NULL)
        return true;
    /* pcap_dump reports nothing: the error flag of the stream is the only trace. */
    bool ok = pcap_dump_flush(cap->dumper) == 0 && !ferror(pcap_dump_file(cap->dumper));
    if (!ok)
        snprintf(error, CAPTURE_ERROR_LEN, "the file given to -w is incomplete: write error");
    pcap_dump_close(cap->dumper);
    cap->dumper = NULL;
    return ok;
}

bool capture_dropped(struct capture *cap, unsigned *dropped)
{
    struct pcap_stat stats;
    if (!cap->live || pcap_stats(cap->pcap, &stats) != 0)
        return false;
    *dropped = stats.ps_drop;
    return true;
}

bool capture_list_interfaces(capture_interface_handler handler, void *user,
                             char error[CAPTURE_ERROR_LEN])
{
    char pcap_error[PCAP_ERRBUF_SIZE] = "";
    pcap_if_t *interfaces = NULL;
    if (pcap_findalldevs(&interfaces, pcap_error) != 0) {
        snprintf(error, CAPTURE_ERROR_LEN, "cannot list interfaces: %s", pcap_error);
        return false;
    }
    for (const pcap_if_t *i = interfaces; i != NULL; i = i->next) {
        struct capture_interface interface = {
            .name = i->name,
            .description = i->description,
            .up = (i->flags & PCAP_IF_UP) != 0,
            .loopback = (i->flags & PCAP_IF_LOOPBACK) != 0,
        };
        handler(user, &interface);
    }
    pcap_freealldevs(interfaces);
    return true;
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
    if (cap->dumper != NULL)
        pcap_dump((u_char *)(void *)cap->dumper, header, data);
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
    if (cap->dumper != NULL)
        pcap_dump_close(cap->dumper);
    pcap_close(cap->pcap);
    free(cap);
}
