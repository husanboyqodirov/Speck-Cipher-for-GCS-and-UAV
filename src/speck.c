#include "speck.h"

#include <openssl/crypto.h>

#define ROR32(x, r) (((x) >> (r)) | ((x) << (32 - (r))))
#define ROL32(x, r) (((x) << (r)) | ((x) >> (32 - (r))))

static uint32_t load32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

void speck64_128_init(speck64_128_ctx *ctx, const uint8_t key[SPECK64_128_KEY_BYTES]) {
    uint32_t k = load32_le(key);
    uint32_t l[3] = {load32_le(key + 4), load32_le(key + 8), load32_le(key + 12)};

    for (uint32_t i = 0; i < SPECK64_128_ROUNDS; i++) {
        ctx->round_keys[i] = k;
        if (i + 1 == SPECK64_128_ROUNDS) {
            break;
        }
        uint32_t new_l = (k + ROR32(l[i % 3], 8)) ^ i;
        l[i % 3] = new_l;
        k = ROL32(k, 3) ^ new_l;
    }

    OPENSSL_cleanse(l, sizeof(l));
    k = 0;
}

static void encrypt_words(const speck64_128_ctx *ctx, uint32_t *x, uint32_t *y) {
    uint32_t a = *x, b = *y;
    for (int i = 0; i < SPECK64_128_ROUNDS; i++) {
        a = (ROR32(a, 8) + b) ^ ctx->round_keys[i];
        b = ROL32(b, 3) ^ a;
    }
    *x = a;
    *y = b;
}

static void decrypt_words(const speck64_128_ctx *ctx, uint32_t *x, uint32_t *y) {
    uint32_t a = *x, b = *y;
    for (int i = SPECK64_128_ROUNDS - 1; i >= 0; i--) {
        b = ROR32(b ^ a, 3);
        a = ROL32((a ^ ctx->round_keys[i]) - b, 8);
    }
    *x = a;
    *y = b;
}

void speck64_128_encrypt(const speck64_128_ctx *ctx, const uint8_t in[SPECK64_BLOCK_BYTES],
                         uint8_t out[SPECK64_BLOCK_BYTES]) {
    uint32_t y = load32_le(in), x = load32_le(in + 4);
    encrypt_words(ctx, &x, &y);
    store32_le(out, y);
    store32_le(out + 4, x);
}

void speck64_128_decrypt(const speck64_128_ctx *ctx, const uint8_t in[SPECK64_BLOCK_BYTES],
                         uint8_t out[SPECK64_BLOCK_BYTES]) {
    uint32_t y = load32_le(in), x = load32_le(in + 4);
    decrypt_words(ctx, &x, &y);
    store32_le(out, y);
    store32_le(out + 4, x);
}

void speck64_128_ctr(const speck64_128_ctx *ctx, uint32_t nonce, uint8_t *buf, size_t len) {
    uint8_t stream[SPECK64_BLOCK_BYTES];
    uint32_t counter = 0;

    while (len > 0) {
        uint32_t x = nonce, y = counter++;
        encrypt_words(ctx, &x, &y);
        store32_le(stream, y);
        store32_le(stream + 4, x);

        size_t n = len < SPECK64_BLOCK_BYTES ? len : SPECK64_BLOCK_BYTES;
        for (size_t i = 0; i < n; i++) {
            buf[i] ^= stream[i];
        }
        buf += n;
        len -= n;
    }

    OPENSSL_cleanse(stream, sizeof(stream));
}

void speck64_128_wipe(speck64_128_ctx *ctx) {
    OPENSSL_cleanse(ctx, sizeof(*ctx));
}
