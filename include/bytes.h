/* Big-endian field readers. They work byte by byte, so the buffer may have any
 * alignment and the host any endianness. The caller has already checked bounds. */
#ifndef PKTSCOPE_BYTES_H
#define PKTSCOPE_BYTES_H

#include <stdint.h>

static inline uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)((unsigned)p[0] << 8 | p[1]);
}

static inline uint32_t read_be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

#endif
