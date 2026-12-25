#include "cli.h"

#include <string.h>

#include "test.h"

#define MAX_ARGS 16

/* Splits on '|' so that arguments may contain spaces. */
static enum cli_result parse(const char *line, struct cli_options *opts)
{
    static char buffer[256]; /* opts keeps pointers into it */
    static char program[] = "pktscope";
    char *argv[MAX_ARGS + 1] = {program};
    int argc = 1;

    snprintf(buffer, sizeof buffer, "%s", line);
    for (char *arg = strtok(buffer, "|"); arg != NULL && argc < MAX_ARGS; arg = strtok(NULL, "|"))
        argv[argc++] = arg;

    FILE *sink = fopen("/dev/null", "w");
    if (sink == NULL)
        return CLI_ERROR;
    enum cli_result result = cli_parse(argc, argv, opts, sink, sink);
    fclose(sink);
    return result;
}

static void test_valid(void)
{
    struct cli_options o;
    CHECK(parse("-r|a.pcap", &o) == CLI_RUN);
    CHECK(strcmp(o.read_path, "a.pcap") == 0);
    CHECK(o.interface == NULL && o.max_packets == 0);
    CHECK(o.scan_ports == 20 && o.scan_window == 10);

    CHECK(parse("-i|wlan0|-f|tcp port 443|-c|5|-w|out.pcap|-x", &o) == CLI_RUN);
    CHECK(strcmp(o.interface, "wlan0") == 0 && strcmp(o.filter, "tcp port 443") == 0);
    CHECK(o.max_packets == 5 && o.hexdump && strcmp(o.write_path, "out.pcap") == 0);

    CHECK(parse("-r|a|--flows|--dns|--detect|--json|--scan-ports|7|--scan-window=3", &o) ==
          CLI_RUN);
    CHECK(o.flows && o.dns && o.detect && o.json && o.scan_ports == 7 && o.scan_window == 3);

    CHECK(parse("-l", &o) == CLI_RUN && o.list_interfaces);
    CHECK(parse("-h", &o) == CLI_DONE);
    CHECK(parse("--help", &o) == CLI_DONE);
    CHECK(parse("--version", &o) == CLI_DONE);
}

static void test_invalid(void)
{
    static const char *const lines[] = {
        "",
        "-z",
        "--bogus",
        "-r",
        "-r|a|-i|b",
        "-r|a|extra",
        "-f|tcp",
        "-l|-r|a",
        "-l|--json",
        "-r|a|-c|0",
        "-r|a|-c|-1",
        "-r|a|-c|+1",
        "-r|a|-c|5x",
        "-r|a|-c| 5",
        "-r|a|-c|99999999999999999999",
        "-r|a|-x|--json",
        "-r|a|-x|--flows",
        "-r|a|-w|-",
        "-r|a|--scan-ports|5",
        "-r|a|--detect|--scan-ports|0",
        "-r|a|--detect|--scan-ports|1025",
        "-r|a|--detect|--scan-window|3601",
    };
    struct cli_options o;
    for (size_t i = 0; i < sizeof lines / sizeof lines[0]; i++) {
        enum cli_result result = parse(lines[i], &o);
        CHECK(result == CLI_ERROR);
        if (result != CLI_ERROR)
            fprintf(stderr, "  accepted: %s\n", lines[i]);
    }
}

int main(void)
{
    test_valid();
    test_invalid();
    return test_report("cli");
}
