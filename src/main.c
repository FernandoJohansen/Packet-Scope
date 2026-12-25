#include <stdio.h>

#include "cli.h"

int main(int argc, char **argv)
{
    struct cli_options opts;
    switch (cli_parse(argc, argv, &opts, stdout, stderr)) {
    case CLI_DONE:
        return EXIT_OK;
    case CLI_ERROR:
        return EXIT_USAGE;
    case CLI_RUN:
        break;
    }
    return EXIT_OK;
}
