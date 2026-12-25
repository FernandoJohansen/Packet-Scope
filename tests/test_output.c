#include "output.h"

#include <stdlib.h>
#include <string.h>

#include "test.h"

typedef void (*renderer)(FILE *out, const uint8_t *bytes, size_t len);

static bool renders_as(renderer render, const char *input, size_t len, const char *expected)
{
    char *text = NULL;
    size_t size = 0;
    FILE *out = open_memstream(&text, &size);
    if (out == NULL)
        return false;
    render(out, (const uint8_t *)input, len);
    fclose(out);
    bool equal = strcmp(text, expected) == 0;
    if (!equal)
        fprintf(stderr, "  got: %s\n", text);
    free(text);
    return equal;
}

static void test_terminal_escaping(void)
{
    CHECK(renders_as(output_escaped, "plain text", 10, "plain text"));
    CHECK(renders_as(output_escaped, "\x1b[31m", 5, "\\x1b[31m"));
    CHECK(renders_as(output_escaped, "a\nb\0c", 5, "a\\x0ab\\x00c"));
    CHECK(renders_as(output_escaped, "\\x1b", 4, "\\\\x1b"));       /* cannot fake an escape */
    CHECK(renders_as(output_escaped, "a\" \"b", 5, "a\\\" \\\"b")); /* nor close the quotes */
    CHECK(renders_as(output_escaped, "\x9b\x7f\xff", 3, "\\x9b\\x7f\\xff")); /* 0x9b: 8-bit CSI */
}

static void test_json_escaping(void)
{
    CHECK(renders_as(output_json_string, "a\"b\\c", 5, "\"a\\\"b\\\\c\""));
    CHECK(renders_as(output_json_string, "\x1b\n\0", 3, "\"\\u001b\\u000a\\u0000\""));
    CHECK(renders_as(output_json_string, "\xc3\x28\xff", 3, "\"\\u00c3(\\u00ff\""));
    CHECK(renders_as(output_json_string, "", 0, "\"\""));
}

static void test_hexdump(void)
{
    CHECK(renders_as(output_hexdump, "", 0, ""));
    CHECK(renders_as(output_hexdump, "ABCDEFGHIJKLMNOP\x1b", 17,
                     "    0000  41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f 50  "
                     "ABCDEFGHIJKLMNOP\n"
                     "    0010  1b                                               .\n"));
}

int main(void)
{
    test_terminal_escaping();
    test_json_escaping();
    test_hexdump();
    return test_report("output");
}
