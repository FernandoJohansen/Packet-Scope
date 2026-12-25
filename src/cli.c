#include "cli.h"

#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "detect.h"

enum {
    OPT_VERSION = 256, /* above any char, so it cannot clash with a short option */
    OPT_FLOWS,
    OPT_DNS,
    OPT_DETECT,
    OPT_JSON,
    OPT_SCAN_PORTS,
    OPT_SCAN_WINDOW,
};

static const struct option long_options[] = {
    {"help", no_argument, NULL, 'h'},
    {"version", no_argument, NULL, OPT_VERSION},
    {"flows", no_argument, NULL, OPT_FLOWS},
    {"dns", no_argument, NULL, OPT_DNS},
    {"detect", no_argument, NULL, OPT_DETECT},
    {"json", no_argument, NULL, OPT_JSON},
    {"scan-ports", required_argument, NULL, OPT_SCAN_PORTS},
    {"scan-window", required_argument, NULL, OPT_SCAN_WINDOW},
    {NULL, 0, NULL, 0},
};

/* Tells "given with the default value" apart from "not given". */
struct seen {
    bool scan_tuning;
};

static void print_usage(FILE *stream)
{
    fprintf(stream,
            "Usage: pktscope (-r FILE | -i IFACE) [options]\n"
            "       pktscope -l\n"
            "\n"
            "Source:\n"
            "  -r FILE            read packets from a pcap file ('-' for stdin)\n"
            "  -i IFACE           capture live from an interface\n"
            "  -l                 list capture interfaces\n"
            "  -f EXPR            BPF filter, e.g. \"tcp port 443\"\n"
            "  -c N               stop after N packets\n"
            "\n"
            "Views (default: one line per packet):\n"
            "  --flows            connection table\n"
            "  --dns              DNS queries and responses (UDP port 53)\n"
            "  --detect           port scan alerts\n"
            "  -x                 add a hex dump to the packet view\n"
            "\n"
            "Output:\n"
            "  --json             one JSON object per line\n"
            "  -w FILE            also save the packets to a pcap file\n"
            "\n"
            "Detection (with --detect):\n"
            "  --scan-ports N     distinct ports that trigger an alert (1-%d, default %d)\n"
            "  --scan-window S    window in seconds (1-%d, default %d)\n"
            "\n"
            "  -h, --help         show this help\n"
            "  --version          show the version\n"
            "\n"
            "Exit status: 0 success, 1 runtime error, 2 incorrect usage.\n"
            "Capture only on networks you own or are authorized to monitor.\n",
            DETECT_MAX_PORTS, CLI_DEFAULT_SCAN_PORTS, DETECT_MAX_WINDOW_S, CLI_DEFAULT_SCAN_WINDOW);
}

static enum cli_result usage_error(FILE *err, const char *message)
{
    fprintf(err, "pktscope: %s\nTry 'pktscope -h' for help.\n", message);
    return CLI_ERROR;
}

/* strtol alone accepts "", " 5", "+5" and "5x"; none of them is a clean count. */
static bool parse_count(const char *text, long max, long *value)
{
    if (text[0] < '0' || text[0] > '9')
        return false;
    char *end = NULL;
    errno = 0;
    long parsed = strtol(text, &end, 10);
    if (errno != 0 || *end != '\0' || parsed < 1 || parsed > max)
        return false;
    *value = parsed;
    return true;
}

static enum cli_result parse_number(int opt, const char *text, struct cli_options *opts, FILE *err)
{
    long value = 0;
    switch (opt) {
    case 'c':
        if (!parse_count(text, INT_MAX, &value))
            return usage_error(err, "-c needs a positive integer");
        opts->max_packets = (int)value;
        break;
    case OPT_SCAN_PORTS:
        if (!parse_count(text, DETECT_MAX_PORTS, &value))
            return usage_error(err, "--scan-ports is out of range");
        opts->scan_ports = (unsigned)value;
        break;
    default:
        if (!parse_count(text, DETECT_MAX_WINDOW_S, &value))
            return usage_error(err, "--scan-window is out of range");
        opts->scan_window = (unsigned)value;
        break;
    }
    return CLI_RUN;
}

static enum cli_result apply_option(int opt, struct cli_options *opts, struct seen *seen, FILE *out,
                                    FILE *err)
{
    switch (opt) {
    case 'r':
        opts->read_path = optarg;
        break;
    case 'i':
        opts->interface = optarg;
        break;
    case 'f':
        opts->filter = optarg;
        break;
    case 'w':
        opts->write_path = optarg;
        break;
    case 'l':
        opts->list_interfaces = true;
        break;
    case 'x':
        opts->hexdump = true;
        break;
    case OPT_FLOWS:
        opts->flows = true;
        break;
    case OPT_DNS:
        opts->dns = true;
        break;
    case OPT_DETECT:
        opts->detect = true;
        break;
    case OPT_JSON:
        opts->json = true;
        break;
    case OPT_SCAN_PORTS:
    case OPT_SCAN_WINDOW:
        seen->scan_tuning = true;
        return parse_number(opt, optarg, opts, err);
    case 'c':
        return parse_number(opt, optarg, opts, err);
    case 'h':
        print_usage(out);
        return CLI_DONE;
    case OPT_VERSION:
        fprintf(out, "pktscope %s\n", PKTSCOPE_VERSION);
        return CLI_DONE;
    case ':':
        return usage_error(err, "option requires an argument");
    default:
        return usage_error(err, "unknown or ambiguous option");
    }
    return CLI_RUN;
}

/* Combinations that cannot do what was asked are refused, never silently ignored. */
static enum cli_result validate(const struct cli_options *opts, const struct seen *seen, FILE *err)
{
    bool has_source = opts->read_path != NULL || opts->interface != NULL;
    bool has_view = opts->flows || opts->dns || opts->detect;

    if (opts->list_interfaces) {
        if (has_source || has_view || opts->filter != NULL || opts->write_path != NULL ||
            opts->max_packets != 0 || opts->hexdump || opts->json || seen->scan_tuning)
            return usage_error(err, "-l cannot be combined with other options");
        return CLI_RUN;
    }
    if (opts->read_path != NULL && opts->interface != NULL)
        return usage_error(err, "-r and -i are mutually exclusive");
    if (!has_source)
        return usage_error(err, "one of -r, -i or -l is required");
    if (opts->hexdump && (has_view || opts->json))
        return usage_error(err, "-x only applies to the text packet view");
    if (seen->scan_tuning && !opts->detect)
        return usage_error(err, "--scan-ports and --scan-window need --detect");
    if (opts->write_path != NULL && strcmp(opts->write_path, "-") == 0)
        return usage_error(err, "-w needs a file name: stdout already carries the report");
    return CLI_RUN;
}

enum cli_result cli_parse(int argc, char **argv, struct cli_options *opts, FILE *out, FILE *err)
{
    struct seen seen = {0};
    *opts = (struct cli_options){
        .scan_ports = CLI_DEFAULT_SCAN_PORTS,
        .scan_window = CLI_DEFAULT_SCAN_WINDOW,
    };

    optind = 0; /* glibc: full reset, so that tests can parse several command lines */
    opterr = 0; /* messages are ours, and go to `err` */
    int opt;
    while ((opt = getopt_long(argc, argv, ":r:i:f:c:w:lxh", long_options, NULL)) != -1) {
        enum cli_result result = apply_option(opt, opts, &seen, out, err);
        if (result != CLI_RUN)
            return result;
    }
    if (optind < argc)
        return usage_error(err, "unexpected argument");
    return validate(opts, &seen, err);
}
