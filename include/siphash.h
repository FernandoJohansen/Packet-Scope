/* SipHash-2-4 (Aumasson and Bernstein, 2012): a keyed hash made for tables whose
 * keys an attacker chooses. Mixing a random seed into a simple hash such as FNV
 * is not enough: collisions can be found that hold for every seed. */
#ifndef PKTSCOPE_SIPHASH_H
#define PKTSCOPE_SIPHASH_H

#include <stddef.h>
#include <stdint.h>

struct siphash_key {
    uint64_t k0;
    uint64_t k1;
};

static inline uint64_t siphash_rotl(uint64_t x, unsigned bits)
{
    return x << bits | x >> (64 - bits);
}

static inline void siphash_rounds(uint64_t v[4], int rounds)
{
    for (int i = 0; i < rounds; i++) {
        v[0] += v[1];
        v[1] = siphash_rotl(v[1], 13) ^ v[0];
        v[0] = siphash_rotl(v[0], 32);
        v[2] += v[3];
        v[3] = siphash_rotl(v[3], 16) ^ v[2];
        v[0] += v[3];
        v[3] = siphash_rotl(v[3], 21) ^ v[0];
        v[2] += v[1];
        v[1] = siphash_rotl(v[1], 17) ^ v[2];
        v[2] = siphash_rotl(v[2], 32);
    }
}

static inline uint64_t siphash(const struct siphash_key *key, const uint8_t *data, size_t len)
{
    uint64_t v[4] = {
        key->k0 ^ 0x736f6d6570736575U,
        key->k1 ^ 0x646f72616e646f6dU,
        key->k0 ^ 0x6c7967656e657261U,
        key->k1 ^ 0x7465646279746573U,
    };
    uint64_t word = 0;
    for (size_t i = 0; i < len; i++) {
        word |= (uint64_t)data[i] << (8 * (i % 8));
        if (i % 8 == 7) {
            v[3] ^= word;
            siphash_rounds(v, 2);
            v[0] ^= word;
            word = 0;
        }
    }
    word |= (uint64_t)len << 56; /* the last word carries the length */
    v[3] ^= word;
    siphash_rounds(v, 2);
    v[0] ^= word;
    v[2] ^= 0xFF;
    siphash_rounds(v, 4);
    return v[0] ^ v[1] ^ v[2] ^ v[3];
}

#endif
