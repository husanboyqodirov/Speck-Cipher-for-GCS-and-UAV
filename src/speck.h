/*
    Speck64/128 block cipher (Beaulieu et al., "The SIMON and SPECK
    Families of Lightweight Block Ciphers", 2013) and a counter (CTR)
    mode built on it.

    Speck is an add-rotate-xor (ARX) design: it uses no lookup tables, so
    its running time does not depend on the key or the data.

    Byte order follows the reference implementation: words are stored
    little-endian, a block is the y word followed by the x word, and a key
    is k0, l0, l1, l2.
*/

#ifndef SPECK_H
#define SPECK_H

#include <stddef.h>
#include <stdint.h>

#define SPECK64_BLOCK_BYTES 8
#define SPECK64_128_KEY_BYTES 16
#define SPECK64_128_ROUNDS 27

typedef struct {
    uint32_t round_keys[SPECK64_128_ROUNDS];
} speck64_128_ctx;

/* Expands a 16-byte key into the round keys. */
void speck64_128_init(speck64_128_ctx *ctx, const uint8_t key[SPECK64_128_KEY_BYTES]);

/* Encrypts or decrypts one 8-byte block. in and out may be the same buffer. */
void speck64_128_encrypt(const speck64_128_ctx *ctx, const uint8_t in[SPECK64_BLOCK_BYTES],
                         uint8_t out[SPECK64_BLOCK_BYTES]);
void speck64_128_decrypt(const speck64_128_ctx *ctx, const uint8_t in[SPECK64_BLOCK_BYTES],
                         uint8_t out[SPECK64_BLOCK_BYTES]);

/*
    Counter mode: XORs buf with the keystream E(nonce || block_index) for
    block_index = 0, 1, 2, ... Encrypting and decrypting are the same
    operation. A (key, nonce) pair must never be used twice, and a single
    call covers at most 2^32 blocks.
*/
void speck64_128_ctr(const speck64_128_ctx *ctx, uint32_t nonce, uint8_t *buf, size_t len);

/* Overwrites the round keys with zeros in a way the compiler keeps. */
void speck64_128_wipe(speck64_128_ctx *ctx);

#endif
