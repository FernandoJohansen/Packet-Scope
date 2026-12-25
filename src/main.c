#include <inttypes.h>
#include <signal.h>
#include <stdio.h>

#include "capture.h"
#include "cli.h"
#include "decode.h"
#include "output.h"

struct app {
    struct cli_options opts;
    struct capture *capture;
    enum link_type link;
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

static void handle_packet(void *user, const struct capture_packet *raw)
{
    struct app *app = user;
    struct packet pkt;
    count_packet(app, decode_packet(app->link, raw->data, raw->caplen, &pkt));
    show_packet(app, raw, &pkt);
    if (ferror(stdout))
        capture_break(app->capture); /* disk full or closed pipe: stop early */
}

static void print_summary(const struct app *app)
{
    fprintf(stderr, "%" PRIu64 " packets read, %" PRIu64 " malformed, %" PRIu64 " truncated\n",
            app->packets, app->malformed, app->truncated);
}

static bool open_capture(struct app *app, char error[CAPTURE_ERROR_LEN])
{
    app->capture = capture_open_file(app->opts.read_path, error);
    return app->capture != NULL && capture_link_type(app->capture, &app->link, error);
}

static int run(struct app *app)
{
    char error[CAPTURE_ERROR_LEN] = "";
    int exit_code = EXIT_RUNTIME;

    if (!open_capture(app, error)) {
        fprintf(stderr, "pktscope: %s\n", error);
        goto cleanup;
    }
    if (!install_signal_handlers(app->capture)) {
        perror("pktscope: sigaction");
        goto cleanup;
    }
    enum capture_end end =
        capture_run(app->capture, app->opts.max_packets, handle_packet, app, error);
    bool output_ok = fflush(stdout) == 0 && !ferror(stdout);
    print_summary(app);

    /* A signal that lands inside read() makes libpcap report EINTR as an error. */
    if (end == CAPTURE_FAILED && !interrupted)
        fprintf(stderr, "pktscope: %s\n", error);
    else if (!output_ok)
        fputs("pktscope: cannot write to standard output\n", stderr);
    else
        exit_code = EXIT_OK;

cleanup:
    restore_signal_handlers();
    capture_close(app->capture);
    return exit_code;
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
    return run(&app);
}
