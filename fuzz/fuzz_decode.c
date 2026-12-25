/* libFuzzer target for decode_packet. The first byte picks the link type; the
 * rest is the packet. Besides what the sanitizers catch, it checks promises of
 * decode.h that a wrong length could break without any invalid access. */
#include <stdlib.h>

#include "decode.h"

static void require(bool condition)
{
    if (!condition)
        abort();
}

/* Forces a read of every payload byte, as a consumer would do. */
static void touch(const uint8_t *data, size_t len)
{
    volatile uint8_t sink = 0;
    for (size_t i = 0; i < len; i++)
        sink ^= data[i];
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;
    enum link_type link = (enum link_type)(data[0] % (LINK_RAW_IP + 1));
    const uint8_t *packet = data + 1;
    size_t len = size - 1;
    struct packet pkt;

    enum decode_status status = decode_packet(link, packet, len, &pkt);
    require(status == pkt.status);
    require((status == DECODE_OK) == (pkt.error_layer == LAYER_NONE));
    require(pkt.vlan_count <= DECODE_MAX_VLAN_TAGS);
    require(pkt.payload >= packet && pkt.payload <= packet + len);
    require(pkt.payload_len <= (size_t)(packet + len - pkt.payload));
    if (pkt.transport != LAYER_NONE) {
        require(pkt.network == LAYER_IPV4 || pkt.network == LAYER_IPV6);
        require(pkt.ip.fragment_offset == 0);
    }
    touch(pkt.payload, pkt.payload_len);
    return 0;
}
