/* Minimal test support: CHECK keeps going after a failure, so one run shows
 * every broken expectation. Each test binary includes this header once. */
#ifndef PKTSCOPE_TEST_H
#define PKTSCOPE_TEST_H

#include <stdio.h>

static int test_checks;
static int test_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        test_checks++;                                                                             \
        if (!(cond)) {                                                                             \
            test_failures++;                                                                       \
            fprintf(stderr, "%s:%d: %s: CHECK failed: %s\n", __FILE__, __LINE__, __func__, #cond); \
        }                                                                                          \
    } while (0)

static inline int test_report(const char *name)
{
    printf("%-14s %d checks, %d failures\n", name, test_checks, test_failures);
    return test_failures == 0 ? 0 : 1;
}

#endif
