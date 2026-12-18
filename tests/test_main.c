/*
    Tests for the Speck cipher and the secure channel.
    Run with: make test   (or make asan for AddressSanitizer/UBSan)
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/rand.h>

#include "channel.h"
#include "common.h"
#include "speck.h"

static int failures = 0;

#define CHECK(cond)                                                                                          \
    do {                                                                                                     \
        if (!(cond)) {                                                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                  \
            failures++;                                                                                      \
        }                                                                                                    \
    } while (0)

/* Official test vector from the Speck paper (Speck64/128). */
static void test_speck_vector(void) {
    const uint8_t key[16] = {0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0a, 0x0b,
                             0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x1a, 0x1b};
    const uint8_t plain[8] = {0x2d, 0x43, 0x75, 0x74, 0x74, 0x65, 0x72, 0x3b}; /* "-Cutter;" */
    const uint8_t cipher[8] = {0x8b, 0x02, 0x4e, 0x45, 0x48, 0xa5, 0x6f, 0x8c};
    uint8_t out[8], back[8];

    speck64_128_ctx ctx;
    speck64_128_init(&ctx, key);
    CHECK(ctx.round_keys[0] == 0x03020100u);
    speck64_128_encrypt(&ctx, plain, out);
    CHECK(memcmp(out, cipher, 8) == 0);
    speck64_128_decrypt(&ctx, out, back);
    CHECK(memcmp(back, plain, 8) == 0);
}

static void test_speck_random_roundtrip(void) {
    for (int i = 0; i < 1000; i++) {
        uint8_t key[16], block[8], tmp[8], back[8];
        RAND_bytes(key, sizeof(key));
        RAND_bytes(block, sizeof(block));
        speck64_128_ctx ctx;
        speck64_128_init(&ctx, key);
        speck64_128_encrypt(&ctx, block, tmp);
        speck64_128_decrypt(&ctx, tmp, back);
        CHECK(memcmp(block, back, 8) == 0);
    }
}

static void test_ctr(void) {
    uint8_t key[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    speck64_128_ctx ctx;
    speck64_128_init(&ctx, key);

    uint8_t msg[37], a[37], b[37];
    for (size_t i = 0; i < sizeof(msg); i++) {
        msg[i] = (uint8_t)i;
    }
    memcpy(a, msg, sizeof(msg));
    memcpy(b, msg, sizeof(msg));
    speck64_128_ctr(&ctx, 7, a, sizeof(a));
    speck64_128_ctr(&ctx, 8, b, sizeof(b));
    CHECK(memcmp(a, msg, sizeof(msg)) != 0);
    CHECK(memcmp(a, b, sizeof(a)) != 0); /* different nonce, different keystream */
    CHECK(memcmp(a, a + 8, 8) != 0);      /* no repeated blocks like ECB */

    /* The first CTR block must equal one Speck encryption of (y=0, x=nonce). */
    uint8_t counter_block[8] = {0, 0, 0, 0, 7, 0, 0, 0}, stream[8];
    speck64_128_encrypt(&ctx, counter_block, stream);
    for (int i = 0; i < 8; i++) {
        CHECK((uint8_t)(a[i] ^ msg[i]) == stream[i]);
    }

    speck64_128_ctr(&ctx, 7, a, sizeof(a));
    CHECK(memcmp(a, msg, sizeof(msg)) == 0);
}

static void make_pair(sc_channel *gcs, sc_channel *uav, const uint8_t *gcs_psk, const uint8_t *uav_psk) {
    uint8_t gn[SC_NONCE_BYTES], un[SC_NONCE_BYTES];
    RAND_bytes(gn, sizeof(gn));
    RAND_bytes(un, sizeof(un));
    memset(gcs, 0, sizeof(*gcs));
    memset(uav, 0, sizeof(*uav));
    CHECK(sc_derive_keys(gcs, SC_ROLE_GCS, gcs_psk, gn, un) == SC_OK);
    CHECK(sc_derive_keys(uav, SC_ROLE_UAV, uav_psk, gn, un) == SC_OK);
}

static void test_frames(void) {
    uint8_t psk[SC_PSK_BYTES], other_psk[SC_PSK_BYTES];
    RAND_bytes(psk, sizeof(psk));
    RAND_bytes(other_psk, sizeof(other_psk));

    sc_channel gcs, uav;
    make_pair(&gcs, &uav, psk, psk);

    uint8_t frame[SC_MAX_FRAME], frame2[SC_MAX_FRAME], out[SC_MAX_PAYLOAD];
    size_t frame_len = 0, frame2_len = 0, out_len = 0;
    sc_msg_type type;
    const char *cmd = "ARM; TAKEOFF 20";

    /* Normal delivery in both directions. */
    CHECK(sc_seal(&gcs, SC_MSG_TEXT, (const uint8_t *)cmd, strlen(cmd), frame, &frame_len) == SC_OK);
    CHECK(frame_len == SC_HEADER_BYTES + strlen(cmd) + SC_TAG_BYTES);
    CHECK(memmem(frame, frame_len, cmd, strlen(cmd)) == NULL); /* not sent in the clear */
    CHECK(sc_open(&uav, frame, frame_len, &type, out, sizeof(out), &out_len) == SC_OK);
    CHECK(type == SC_MSG_TEXT && out_len == strlen(cmd) && memcmp(out, cmd, out_len) == 0);

    CHECK(sc_seal(&uav, SC_MSG_TEXT, (const uint8_t *)"OK", 2, frame2, &frame2_len) == SC_OK);
    CHECK(sc_open(&gcs, frame2, frame2_len, &type, out, sizeof(out), &out_len) == SC_OK);
    CHECK(out_len == 2 && memcmp(out, "OK", 2) == 0);

    /* Replaying the same frame is rejected. */
    CHECK(sc_open(&uav, frame, frame_len, &type, out, sizeof(out), &out_len) == SC_ERR_REPLAY);

    /* Reflection: a GCS frame sent back to the GCS does not verify. */
    CHECK(sc_seal(&gcs, SC_MSG_TEXT, (const uint8_t *)"LAND", 4, frame, &frame_len) == SC_OK);
    CHECK(sc_open(&gcs, frame, frame_len, &type, out, sizeof(out), &out_len) == SC_ERR_AUTH);

    /* Same message twice gives different ciphertexts. */
    CHECK(sc_seal(&gcs, SC_MSG_TEXT, (const uint8_t *)"LAND", 4, frame2, &frame2_len) == SC_OK);
    CHECK(memcmp(frame + SC_HEADER_BYTES, frame2 + SC_HEADER_BYTES, 4) != 0);

    /* Flipping any bit is detected, and a failed frame does not advance the sequence. */
    for (size_t i = 0; i < frame_len; i++) {
        uint8_t bad[SC_MAX_FRAME];
        memcpy(bad, frame, frame_len);
        bad[i] ^= 0x01;
        sc_status st = sc_open(&uav, bad, frame_len, &type, out, sizeof(out), &out_len);
        CHECK(st == SC_ERR_AUTH || st == SC_ERR_PROTOCOL);
    }
    CHECK(sc_open(&uav, frame, frame_len, &type, out, sizeof(out), &out_len) == SC_OK);
    CHECK(out_len == 4 && memcmp(out, "LAND", 4) == 0);

    /* Truncated and oversized frames. */
    CHECK(sc_open(&uav, frame2, frame2_len - 1, &type, out, sizeof(out), &out_len) == SC_ERR_PROTOCOL);
    CHECK(sc_open(&uav, frame2, 3, &type, out, sizeof(out), &out_len) == SC_ERR_PROTOCOL);
    uint8_t big[SC_MAX_PAYLOAD + 1];
    memset(big, 'A', sizeof(big));
    CHECK(sc_seal(&gcs, SC_MSG_TEXT, big, sizeof(big), frame, &frame_len) == SC_ERR_TOO_LONG);
    CHECK(sc_seal(&gcs, SC_MSG_TEXT, big, SC_MAX_PAYLOAD, frame, &frame_len) == SC_OK);

    /* Empty message. */
    sc_channel g2, u2;
    make_pair(&g2, &u2, psk, psk);
    CHECK(sc_seal(&g2, SC_MSG_BYE, NULL, 0, frame, &frame_len) == SC_OK);
    CHECK(sc_open(&u2, frame, frame_len, &type, out, sizeof(out), &out_len) == SC_OK);
    CHECK(type == SC_MSG_BYE && out_len == 0);

    /* Wrong key. */
    sc_channel g3, u3;
    make_pair(&g3, &u3, psk, other_psk);
    CHECK(sc_seal(&g3, SC_MSG_TEXT, (const uint8_t *)"x", 1, frame, &frame_len) == SC_OK);
    CHECK(sc_open(&u3, frame, frame_len, &type, out, sizeof(out), &out_len) == SC_ERR_AUTH);

    /* Random garbage never crashes and never verifies. */
    for (int i = 0; i < 2000; i++) {
        uint8_t junk[SC_MAX_FRAME];
        size_t junk_len = (size_t)(rand() % (int)sizeof(junk));
        RAND_bytes(junk, sizeof(junk));
        if (i % 2 == 0 && junk_len >= SC_HEADER_BYTES) {
            junk[0] = SC_PROTOCOL_VERSION;
        }
        CHECK(sc_open(&uav, junk, junk_len, &type, out, sizeof(out), &out_len) != SC_OK);
    }

    sc_wipe(&gcs);
    sc_wipe(&uav);
}

/* Runs the UAV side in a child process; returns the child's status. */
static int run_uav_child(int fd, const uint8_t *psk, int expect_ok) {
    pid_t pid = fork();
    if (pid == 0) {
        sc_channel ch = {0};
        sc_status st = sc_handshake(&ch, fd, SC_ROLE_UAV, psk);
        if (!expect_ok) {
            _exit(st == SC_ERR_AUTH ? 0 : 1);
        }
        if (st != SC_OK) {
            _exit(2);
        }
        uint8_t out[SC_MAX_PAYLOAD];
        size_t len;
        sc_msg_type type;
        if (sc_recv(&ch, &type, out, sizeof(out), &len) != SC_OK || len != 5 || memcmp(out, "HELLO", 5) != 0) {
            _exit(3);
        }
        if (sc_send(&ch, SC_MSG_TEXT, (const uint8_t *)"ACK", 3) != SC_OK) {
            _exit(4);
        }
        if (sc_send(&ch, SC_MSG_BYE, NULL, 0) != SC_OK) {
            _exit(5);
        }
        _exit(0);
    }
    return (int)pid;
}

static void test_handshake(int same_key) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    set_socket_timeout(sv[0], 5);
    set_socket_timeout(sv[1], 5);

    uint8_t psk[SC_PSK_BYTES], uav_psk[SC_PSK_BYTES];
    RAND_bytes(psk, sizeof(psk));
    memcpy(uav_psk, psk, sizeof(psk));
    if (!same_key) {
        uav_psk[0] ^= 0x80;
    }

    pid_t pid = (pid_t)run_uav_child(sv[1], uav_psk, same_key);
    close(sv[1]);

    sc_channel ch = {0};
    sc_status st = sc_handshake(&ch, sv[0], SC_ROLE_GCS, psk);
    if (same_key) {
        CHECK(st == SC_OK);
        CHECK(sc_send(&ch, SC_MSG_TEXT, (const uint8_t *)"HELLO", 5) == SC_OK);
        uint8_t out[SC_MAX_PAYLOAD];
        size_t len = 0;
        sc_msg_type type;
        CHECK(sc_recv(&ch, &type, out, sizeof(out), &len) == SC_OK);
        CHECK(type == SC_MSG_TEXT && len == 3 && memcmp(out, "ACK", 3) == 0);
        CHECK(sc_recv(&ch, &type, out, sizeof(out), &len) == SC_OK && type == SC_MSG_BYE);
        CHECK(sc_recv(&ch, &type, out, sizeof(out), &len) == SC_EOF);
    } else {
        CHECK(st == SC_ERR_AUTH);
    }
    close(sv[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_role_check(void) {
    /* Two ground stations talking to each other must be refused. */
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    uint8_t psk[SC_PSK_BYTES] = {0};
    pid_t pid = fork();
    if (pid == 0) {
        sc_channel ch = {0};
        close(sv[0]);
        _exit(sc_handshake(&ch, sv[1], SC_ROLE_GCS, psk) == SC_ERR_PROTOCOL ? 0 : 1);
    }
    close(sv[1]);
    sc_channel ch = {0};
    CHECK(sc_handshake(&ch, sv[0], SC_ROLE_GCS, psk) == SC_ERR_PROTOCOL);
    close(sv[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_hex_key(void) {
    uint8_t key[SC_PSK_BYTES];
    const char *good = "00112233445566778899aabbccddeeff\n00112233445566778899AABBCCDDEEFF\n";
    CHECK(parse_hex_key(good, key) == 0);
    CHECK(key[0] == 0x00 && key[1] == 0x11 && key[15] == 0xff && key[31] == 0xff);
    CHECK(parse_hex_key("0011", key) != 0);
    CHECK(parse_hex_key("zz112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", key) != 0);
    CHECK(parse_hex_key("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00", key) != 0);
}

int main(void) {
    test_speck_vector();
    test_speck_random_roundtrip();
    test_ctr();
    test_frames();
    test_handshake(1);
    test_handshake(0);
    test_role_check();
    test_hex_key();

    if (failures == 0) {
        printf("All tests passed.\n");
        return 0;
    }
    fprintf(stderr, "%d check(s) failed.\n", failures);
    return 1;
}
