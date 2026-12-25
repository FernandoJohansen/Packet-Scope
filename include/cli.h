#ifndef PKTSCOPE_CLI_H
#define PKTSCOPE_CLI_H

#include <stdbool.h>
#include <stdio.h>

#define PKTSCOPE_VERSION "1.0.0"

enum {
    EXIT_OK = 0,
    EXIT_RUNTIME = 1,
    EXIT_USAGE = 2,
};

#define CLI_DEFAULT_SCAN_PORTS 20
#define CLI_DEFAULT_SCAN_WINDOW 10

struct cli_options {
    const char *read_path;  /* -r */
    const char *interface;  /* -i */
    const char *filter;     /* -f */
    const char *write_path; /* -w */
    int max_packets;        /* -c; 0 means no limit */
    unsigned scan_ports;    /* --scan-ports */
    unsigned scan_window;   /* --scan-window, in seconds */
    bool list_interfaces;   /* -l */
    bool hexdump;           /* -x */
    bool flows;
    bool dns;
    bool detect;
    bool json;
};

enum cli_result {
    CLI_RUN,   /* options are valid: go on */
    CLI_DONE,  /* -h or --version was served: exit with success */
    CLI_ERROR, /* incorrect usage, already explained on `err` */
};

/* Parses argv into *opts. Strings in *opts point into argv. */
enum cli_result cli_parse(int argc, char **argv, struct cli_options *opts, FILE *out, FILE *err);

#endif
