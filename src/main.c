#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <sys/random.h>

#include "capture.h"
#include "cli.h"
#include "decode.h"
#include "detect.h"
#include "dns.h"
#include "flow.h"
#include "output.h"

struct app {
    struct cli_options opts;
    struct capture *capture;
    enum link_type link;
    struct flow_table *flows;  /* only with --flows */
    struct detector *detector; /* only with --detect */
    bool out_of_memory;
    uint64_t packets;
    uint64_t truncated;
    uint64_t malformed;
};

static volatile sig_atomic_t interrupted;
static struct capture *signal_target; /* set before the handler is installed */

static void on_signal(int signum)
{
    (void)signum;
    interrupted = 1;
    capture_break(signal_target);
}

static bool install_signal_handlers(struct capture *cap)
{
    signal_target = cap;
    /* No SA_RESTART: a read blocked on a pipe must return. SA_RESETHAND: a
     * second Ctrl+C kills the process if the shutdown itself gets stuck. */
    struct sigaction action = {.sa_handler = on_signal, .sa_flags = (int)SA_RESETHAND};
    sigemptyset(&action.sa_mask);
    return sigaction(SIGINT, &action, NULL) == 0 && sigaction(SIGTERM, &action, NULL) == 0;
}

/* After this no handler can touch a capture that is about to be freed. */
static void restore_signal_handlers(void)
{
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
}

static void count_packet(struct app *app, enum decode_status status)
{
    app->packets++;
    if (status == DECODE_TRUNCATED)
        app->truncated++;
    else if (status == DECODE_MALFORMED)
        app->malformed++;
}

static void show_packet(const struct app *app, const struct capture_packet *raw,
                        const struct packet *pkt)
{
    if (app->opts.json) {
        output_packet_json(stdout, raw, pkt);
        return;
    }
    output_packet_text(stdout, raw, pkt);
    if (app->opts.hexdump)
        output_hexdump(stdout, raw->data, raw->caplen);
}

static bool is_dns(const struct packet *pkt)
{
    return pkt->transport == LAYER_UDP && (pkt->src_port == DNS_PORT || pkt->dst_port == DNS_PORT);
}

/* A DNS message that ends early is only suspicious if its packet was complete. */
static enum decode_status judge_dns(const struct packet *pkt, enum dns_status status)
{
    if (status == DNS_OK)
        return pkt->status;
    if (status == DNS_TRUNCATED && (pkt->status == DECODE_TRUNCATED || pkt->ip.more_fragments))
        return DECODE_TRUNCATED;
    return DECODE_MALFORMED;
}

static enum decode_status show_dns(const struct app *app, const struct capture_packet *raw,
                                   const struct packet *pkt)
{
    struct dns_message dns;
    enum decode_status status = judge_dns(pkt, dns_parse(pkt->payload, pkt->payload_len, &dns));
    if (app->opts.json)
        output_dns_json(stdout, raw, pkt, &dns, status);
    else
        output_dns_text(stdout, raw, pkt, &dns, status);
    return status;
}

static void show_flow(void *user, const struct flow *flow, enum flow_end reason)
{
    const struct app *app = user;
    if (app->opts.json)
        output_flow_json(stdout, flow, reason);
    else
        output_flow_text(stdout, flow, reason);
}

static void detect_scan(const struct app *app, const struct capture_packet *raw,
                        const struct packet *pkt)
{
    struct scan_alert alert;
    if (!detector_add(app->detector, pkt, raw->ts_us, &alert))
        return;
    if (app->opts.json)
        output_alert_json(stdout, &alert);
    else
        output_alert_text(stderr, &alert);
}

static void handle_packet(void *user, const struct capture_packet *raw)
{
    struct app *app = user;
    struct packet pkt;
    enum decode_status status = decode_packet(app->link, raw->data, raw->caplen, &pkt);

    if (app->opts.dns && is_dns(&pkt))
        status = show_dns(app, raw, &pkt);
    if (app->flows != NULL && !flow_table_add(app->flows, &pkt, raw->ts_us, raw->wire_len))
        app->out_of_memory = true;
    if (app->detector != NULL)
        detect_scan(app, raw, &pkt);
    if (!app->opts.dns && !app->opts.flows && !app->opts.detect)
        show_packet(app, raw, &pkt);
    count_packet(app, status);
    if (app->out_of_memory || ferror(stdout)) /* stdout: disk full, for instance */
        capture_break(app->capture);
}

/* Buffered output can fail as late as here. Losing it must not look like success. */
static bool flush_stdout(void)
{
    if (fflush(stdout) == 0 && !ferror(stdout))
        return true;
    fputs("pktscope: cannot write to standard output\n", stderr);
    return false;
}

static void print_summary(const struct app *app)
{
    fprintf(stderr, "%" PRIu64 " packets read, %" PRIu64 " malformed, %" PRIu64 " truncated",
            app->packets, app->malformed, app->truncated);
    unsigned dropped = 0;
    if (capture_dropped(app->capture, &dropped))
        fprintf(stderr, ", %u dropped by the kernel", dropped);
    fputc('\n', stderr);
}

static bool open_source(struct app *app, char error[CAPTURE_ERROR_LEN])
{
    if (app->opts.read_path != NULL) {
        app->capture = capture_open_file(app->opts.read_path, error);
        return app->capture != NULL;
    }
    char warning[CAPTURE_ERROR_LEN];
    app->capture = capture_open_live(app->opts.interface, warning, error);
    if (warning[0] != '\0')
        fprintf(stderr, "pktscope: warning: %s\n", warning);
    /* Someone may be watching live, even through a pipe: do not hold lines back. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    return app->capture != NULL;
}

/* The order matters: opening the source is the only step that needs privileges,
 * so they are gone before the filter is parsed and the output file is created. */
static bool open_capture(struct app *app, char error[CAPTURE_ERROR_LEN])
{
    bool still_root = false;
    if (!open_source(app, error) || !capture_drop_privileges(&still_root, error))
        return false;
    if (still_root)
        fputs("pktscope: warning: running as root; prefer setcap or sudo\n", stderr);
    if (!capture_link_type(app->capture, &app->link, error))
        return false;
    if (app->opts.filter != NULL && !capture_set_filter(app->capture, app->opts.filter, error))
        return false;
    return app->opts.write_path == NULL ||
           capture_save_to(app->capture, app->opts.write_path, error);
}

static bool prepare_flows(struct app *app, const struct siphash_key *seed)
{
    struct flow_config config = {
        .max_flows = FLOW_DEFAULT_MAX,
        .max_buckets = FLOW_DEFAULT_MAX_BUCKETS,
        .idle_us = FLOW_DEFAULT_IDLE_US,
        .seed = *seed,
    };
    app->flows = flow_table_create(&config, show_flow, app);
    if (app->flows != NULL && !app->opts.json)
        output_flow_header(stdout);
    return app->flows != NULL;
}

static bool prepare_detector(struct app *app, const struct siphash_key *seed)
{
    struct detect_config config = {
        .ports = app->opts.scan_ports,
        .window_us = (int64_t)app->opts.scan_window * 1000000,
        .seed = *seed,
    };
    app->detector = detector_create(&config);
    return app->detector != NULL;
}

/* Creates the state that the chosen views need. */
static bool prepare_views(struct app *app, char error[CAPTURE_ERROR_LEN])
{
    struct siphash_key seed;
    if (getrandom(&seed, sizeof seed, 0) != (ssize_t)sizeof seed) {
        snprintf(error, CAPTURE_ERROR_LEN, "cannot get random bytes");
        return false;
    }
    if ((app->opts.flows && !prepare_flows(app, &seed)) ||
        (app->opts.detect && !prepare_detector(app, &seed))) {
        snprintf(error, CAPTURE_ERROR_LEN, "out of memory");
        return false;
    }
    return true;
}

/* Runs the capture to its end. Returns false if anything was lost on the way. */
static bool process(struct app *app)
{
    char error[CAPTURE_ERROR_LEN] = "";
    bool ok = true;
    /* A signal that lands inside read() makes libpcap report EINTR as an error. */
    if (capture_run(app->capture, app->opts.max_packets, handle_packet, app, error) ==
            CAPTURE_FAILED &&
        !interrupted) {
        fprintf(stderr, "pktscope: %s\n", error);
        ok = false;
    }
    if (app->flows != NULL)
        flow_table_finish(app->flows);
    if (app->out_of_memory) {
        fputs("pktscope: out of memory\n", stderr);
        ok = false;
    }
    if (!flush_stdout())
        ok = false;
    if (!capture_finish_save(app->capture, error)) {
        fprintf(stderr, "pktscope: %s\n", error);
        ok = false;
    }
    print_summary(app);
    return ok;
}

static int run(struct app *app)
{
    char error[CAPTURE_ERROR_LEN] = "";
    int exit_code = EXIT_RUNTIME;

    if (!open_capture(app, error) || !prepare_views(app, error)) {
        fprintf(stderr, "pktscope: %s\n", error);
        goto cleanup;
    }
    if (!install_signal_handlers(app->capture)) {
        perror("pktscope: sigaction");
        goto cleanup;
    }
    if (process(app))
        exit_code = EXIT_OK;

cleanup:
    restore_signal_handlers();
    capture_close(app->capture);
    flow_table_destroy(app->flows);
    detector_destroy(app->detector);
    return exit_code;
}

static void show_interface(void *user, const struct capture_interface *interface)
{
    (void)user;
    output_interface(stdout, interface);
}

static int list_interfaces(void)
{
    char error[CAPTURE_ERROR_LEN] = "";
    if (!capture_list_interfaces(show_interface, NULL, error)) {
        fprintf(stderr, "pktscope: %s\n", error);
        return EXIT_RUNTIME;
    }
    return flush_stdout() ? EXIT_OK : EXIT_RUNTIME;
}

int main(int argc, char **argv)
{
    struct app app = {0};
    switch (cli_parse(argc, argv, &app.opts, stdout, stderr)) {
    case CLI_DONE:
        return EXIT_OK;
    case CLI_ERROR:
        return EXIT_USAGE;
    case CLI_RUN:
        break;
    }
    return app.opts.list_interfaces ? list_interfaces() : run(&app);
}
