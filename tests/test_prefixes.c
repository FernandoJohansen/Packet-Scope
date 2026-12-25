/* Decodes every prefix of every packet in the valid_*.pcap files.
 *
 * Each prefix is copied to a heap block of its exact size, so that ASan catches
 * a read of even one byte past the end. The property checked is stronger than
 * "does not crash": cutting a valid packet must never make it look malformed. */
#include <glob.h>
#include <stdlib.h>
#include <string.h>

#include "capture.h"
#include "test.h"

struct context {
    const char *path;
    enum link_type link;
    unsigned index;
    size_t prefixes;
};

static bool payload_is_inside(const struct packet *pkt, const uint8_t *data, size_t len)
{
    if (pkt->payload_len == 0)
        return true;
    return pkt->payload >= data && pkt->payload <= data + len &&
           pkt->payload_len <= (size_t)(data + len - pkt->payload);
}

static void check_prefix(struct context *ctx, const uint8_t *data, size_t len, size_t full_len)
{
    uint8_t *copy = malloc(len);
    CHECK(copy != NULL || len == 0);
    if (copy == NULL && len > 0)
        return;
    if (len > 0)
        memcpy(copy, data, len);

    struct packet pkt;
    enum decode_status status = decode_packet(ctx->link, copy, len, &pkt);
    bool as_expected = len == full_len ? status == DECODE_OK : status != DECODE_MALFORMED;
    CHECK(as_expected);
    CHECK(payload_is_inside(&pkt, copy, len));
    if (!as_expected)
        fprintf(stderr, "  %s packet %u, %zu of %zu bytes: status %d in %s\n", ctx->path,
                ctx->index, len, full_len, (int)status, layer_name(pkt.error_layer));
    ctx->prefixes++;
    free(copy);
}

static void on_packet(void *user, const struct capture_packet *raw)
{
    struct context *ctx = user;
    for (size_t len = 0; len <= raw->caplen; len++)
        check_prefix(ctx, raw->data, len, raw->caplen);
    ctx->index++;
}

static size_t check_file(const char *path)
{
    char error[CAPTURE_ERROR_LEN] = "";
    struct context ctx = {.path = path};
    struct capture *cap = capture_open_file(path, error);
    bool opened = cap != NULL && capture_link_type(cap, &ctx.link, error);
    CHECK(opened);
    if (opened)
        CHECK(capture_run(cap, 0, on_packet, &ctx, error) == CAPTURE_FINISHED);
    capture_close(cap);
    return ctx.prefixes;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s PCAP_DIR\n", argv[0]);
        return 2;
    }
    char pattern[4096];
    snprintf(pattern, sizeof pattern, "%s/valid_*.pcap", argv[1]);

    glob_t files;
    size_t prefixes = 0;
    bool found = glob(pattern, 0, NULL, &files) == 0;
    CHECK(found); /* an empty list would make the test pass without testing anything */
    if (found) {
        for (size_t i = 0; i < files.gl_pathc; i++)
            prefixes += check_file(files.gl_pathv[i]);
        globfree(&files);
    }
    printf("%-14s %zu prefixes decoded\n", "prefixes", prefixes);
    return test_report("prefixes");
}
