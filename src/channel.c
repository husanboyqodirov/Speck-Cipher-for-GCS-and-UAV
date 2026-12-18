#include "channel.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#define HELLO_MAGIC "SPK"
#define HELLO_BYTES (3 + 1 + 1 + SC_NONCE_BYTES)
#define KDF_INFO "speck-gcs-uav v2 session keys"
#define CONFIRM_LABEL "speck-gcs-uav v2 key confirmation"
#define SEQ_LIMIT ((uint64_t)UINT32_MAX + 1)

const char *sc_strerror(sc_status status) {
    switch (status) {
    case SC_OK: return "ok";
    case SC_EOF: return "the other side closed the connection";
    case SC_ERR_IO: return "network error or timeout";
    case SC_ERR_PROTOCOL: return "malformed data or a different program version on the other side";
    case SC_ERR_AUTH: return "authentication failed (wrong key or tampered data)";
    case SC_ERR_REPLAY: return "message out of order (possible replay)";
    case SC_ERR_TOO_LONG: return "message too long";
    case SC_ERR_CRYPTO: return "cryptographic library error";
    case SC_ERR_EXHAUSTED: return "session message limit reached; reconnect to continue";
    }
    return "unknown error";
}

/* ---- socket helpers ---------------------------------------------------- */

static sc_status write_full(int fd, const uint8_t *buf, size_t len) {
    while (len > 0) {
        ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return SC_ERR_IO;
        }
        buf += n;
        len -= (size_t)n;
    }
    return SC_OK;
}

/* Returns SC_EOF only if the peer closed before the first byte. */
static sc_status read_full(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n == 0) {
            return got == 0 ? SC_EOF : SC_ERR_PROTOCOL;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return SC_ERR_IO;
        }
        got += (size_t)n;
    }
    return SC_OK;
}

/* ---- crypto helpers ---------------------------------------------------- */

static sc_status hmac_sha256(const uint8_t key[SC_MAC_KEY_BYTES], const uint8_t *data, size_t len,
                             uint8_t tag[SC_TAG_BYTES]) {
    size_t out_len = 0;
    if (EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, key, SC_MAC_KEY_BYTES, data, len, tag, SC_TAG_BYTES,
                  &out_len) == NULL ||
        out_len != SC_TAG_BYTES) {
        return SC_ERR_CRYPTO;
    }
    return SC_OK;
}

static int tag_matches(const uint8_t key[SC_MAC_KEY_BYTES], const uint8_t *data, size_t len,
                       const uint8_t received[SC_TAG_BYTES]) {
    uint8_t expected[SC_TAG_BYTES];
    if (hmac_sha256(key, data, len, expected) != SC_OK) {
        return 0;
    }
    int ok = CRYPTO_memcmp(expected, received, SC_TAG_BYTES) == 0;
    OPENSSL_cleanse(expected, sizeof(expected));
    return ok;
}

static sc_status hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                             const char *info, uint8_t *out, size_t out_len) {
    sc_status status = SC_ERR_CRYPTO;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *ctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    if (ctx != NULL) {
        OSSL_PARAM params[5];
        OSSL_PARAM *p = params;
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len);
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, strlen(info));
        *p = OSSL_PARAM_construct_end();
        if (EVP_KDF_derive(ctx, out, out_len, params) == 1) {
            status = SC_OK;
        }
    }
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return status;
}

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t get_be16(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* ---- key schedule ------------------------------------------------------ */

void sc_wipe(sc_channel *ch) {
    int fd = ch->fd;
    sc_trace_fn trace = ch->trace;
    OPENSSL_cleanse(ch, sizeof(*ch));
    ch->fd = fd;
    ch->trace = trace;
}

sc_status sc_derive_keys(sc_channel *ch, sc_role role, const uint8_t psk[SC_PSK_BYTES],
                         const uint8_t gcs_nonce[SC_NONCE_BYTES], const uint8_t uav_nonce[SC_NONCE_BYTES]) {
    /* GCS->UAV cipher key | GCS->UAV MAC key | UAV->GCS cipher key | UAV->GCS MAC key */
    enum { DIR_BYTES = SPECK64_128_KEY_BYTES + SC_MAC_KEY_BYTES };
    uint8_t salt[2 * SC_NONCE_BYTES];
    uint8_t okm[2 * DIR_BYTES];

    memcpy(salt, gcs_nonce, SC_NONCE_BYTES);
    memcpy(salt + SC_NONCE_BYTES, uav_nonce, SC_NONCE_BYTES);

    if (hkdf_sha256(psk, SC_PSK_BYTES, salt, sizeof(salt), KDF_INFO, okm, sizeof(okm)) != SC_OK) {
        OPENSSL_cleanse(okm, sizeof(okm));
        return SC_ERR_CRYPTO;
    }

    const uint8_t *gcs_to_uav = okm;
    const uint8_t *uav_to_gcs = okm + DIR_BYTES;
    const uint8_t *tx = role == SC_ROLE_GCS ? gcs_to_uav : uav_to_gcs;
    const uint8_t *rx = role == SC_ROLE_GCS ? uav_to_gcs : gcs_to_uav;

    ch->role = role;
    speck64_128_init(&ch->tx_cipher, tx);
    memcpy(ch->tx_mac_key, tx + SPECK64_128_KEY_BYTES, SC_MAC_KEY_BYTES);
    speck64_128_init(&ch->rx_cipher, rx);
    memcpy(ch->rx_mac_key, rx + SPECK64_128_KEY_BYTES, SC_MAC_KEY_BYTES);
    ch->tx_seq = 0;
    ch->rx_seq = 0;

    OPENSSL_cleanse(okm, sizeof(okm));
    return SC_OK;
}

/* ---- handshake --------------------------------------------------------- */

static void make_hello(uint8_t hello[HELLO_BYTES], sc_role role, const uint8_t nonce[SC_NONCE_BYTES]) {
    memcpy(hello, HELLO_MAGIC, 3);
    hello[3] = SC_PROTOCOL_VERSION;
    hello[4] = (uint8_t)role;
    memcpy(hello + 5, nonce, SC_NONCE_BYTES);
}

/* confirm = HMAC(sender's MAC key, label || GCS hello || UAV hello) */
static sc_status confirmation(const uint8_t key[SC_MAC_KEY_BYTES], const uint8_t gcs_hello[HELLO_BYTES],
                              const uint8_t uav_hello[HELLO_BYTES], uint8_t tag[SC_TAG_BYTES]) {
    uint8_t transcript[sizeof(CONFIRM_LABEL) - 1 + 2 * HELLO_BYTES];
    size_t label_len = sizeof(CONFIRM_LABEL) - 1;
    memcpy(transcript, CONFIRM_LABEL, label_len);
    memcpy(transcript + label_len, gcs_hello, HELLO_BYTES);
    memcpy(transcript + label_len + HELLO_BYTES, uav_hello, HELLO_BYTES);
    return hmac_sha256(key, transcript, sizeof(transcript), tag);
}

sc_status sc_handshake(sc_channel *ch, int fd, sc_role role, const uint8_t psk[SC_PSK_BYTES]) {
    uint8_t my_nonce[SC_NONCE_BYTES];
    uint8_t my_hello[HELLO_BYTES], peer_hello[HELLO_BYTES];
    uint8_t my_confirm[SC_TAG_BYTES], peer_confirm[SC_TAG_BYTES];
    sc_role peer_role = role == SC_ROLE_GCS ? SC_ROLE_UAV : SC_ROLE_GCS;
    sc_status status;

    sc_trace_fn trace = ch->trace;
    memset(ch, 0, sizeof(*ch));
    ch->fd = fd;
    ch->trace = trace;

    if (RAND_bytes(my_nonce, sizeof(my_nonce)) != 1) {
        return SC_ERR_CRYPTO;
    }
    make_hello(my_hello, role, my_nonce);

    if ((status = write_full(fd, my_hello, sizeof(my_hello))) != SC_OK ||
        (status = read_full(fd, peer_hello, sizeof(peer_hello))) != SC_OK) {
        return status;
    }
    if (memcmp(peer_hello, HELLO_MAGIC, 3) != 0 || peer_hello[3] != SC_PROTOCOL_VERSION) {
        return SC_ERR_PROTOCOL;
    }
    if (peer_hello[4] != (uint8_t)peer_role) {
        /* Two ground stations (or a reflected hello) on one link. */
        return SC_ERR_PROTOCOL;
    }

    const uint8_t *gcs_hello = role == SC_ROLE_GCS ? my_hello : peer_hello;
    const uint8_t *uav_hello = role == SC_ROLE_GCS ? peer_hello : my_hello;
    if ((status = sc_derive_keys(ch, role, psk, gcs_hello + 5, uav_hello + 5)) != SC_OK) {
        goto fail;
    }

    if ((status = confirmation(ch->tx_mac_key, gcs_hello, uav_hello, my_confirm)) != SC_OK ||
        (status = write_full(fd, my_confirm, sizeof(my_confirm))) != SC_OK ||
        (status = read_full(fd, peer_confirm, sizeof(peer_confirm))) != SC_OK) {
        goto fail;
    }
    if (status == SC_OK) {
        uint8_t transcript_check[SC_TAG_BYTES];
        status = confirmation(ch->rx_mac_key, gcs_hello, uav_hello, transcript_check);
        if (status == SC_OK && CRYPTO_memcmp(transcript_check, peer_confirm, SC_TAG_BYTES) != 0) {
            status = SC_ERR_AUTH;
        }
        OPENSSL_cleanse(transcript_check, sizeof(transcript_check));
    }

fail:
    OPENSSL_cleanse(my_nonce, sizeof(my_nonce));
    if (status != SC_OK) {
        sc_wipe(ch);
    }
    return status;
}

/* ---- framing ----------------------------------------------------------- */

sc_status sc_seal(sc_channel *ch, sc_msg_type type, const uint8_t *msg, size_t len, uint8_t *frame,
                  size_t *frame_len) {
    if (len > SC_MAX_PAYLOAD) {
        return SC_ERR_TOO_LONG;
    }
    if (ch->tx_seq >= SEQ_LIMIT) {
        return SC_ERR_EXHAUSTED;
    }

    uint32_t seq = (uint32_t)ch->tx_seq;
    frame[0] = SC_PROTOCOL_VERSION;
    frame[1] = (uint8_t)type;
    put_be16(frame + 2, (uint16_t)len);
    put_be32(frame + 4, seq);

    uint8_t *body = frame + SC_HEADER_BYTES;
    if (len > 0) {
        memcpy(body, msg, len);
    }
    speck64_128_ctr(&ch->tx_cipher, seq, body, len);

    sc_status status = hmac_sha256(ch->tx_mac_key, frame, SC_HEADER_BYTES + len, body + len);
    if (status != SC_OK) {
        return status;
    }

    ch->tx_seq++;
    *frame_len = SC_HEADER_BYTES + len + SC_TAG_BYTES;
    return SC_OK;
}

sc_status sc_open(sc_channel *ch, const uint8_t *frame, size_t frame_len, sc_msg_type *type, uint8_t *out,
                  size_t cap, size_t *len) {
    if (frame_len < SC_HEADER_BYTES + SC_TAG_BYTES || frame[0] != SC_PROTOCOL_VERSION) {
        return SC_ERR_PROTOCOL;
    }
    size_t payload_len = get_be16(frame + 2);
    if (payload_len > SC_MAX_PAYLOAD || frame_len != SC_HEADER_BYTES + payload_len + SC_TAG_BYTES) {
        return SC_ERR_PROTOCOL;
    }
    if (payload_len > cap) {
        return SC_ERR_TOO_LONG;
    }

    /* Check integrity before looking at anything else the sender controls. */
    size_t authed_len = SC_HEADER_BYTES + payload_len;
    if (!tag_matches(ch->rx_mac_key, frame, authed_len, frame + authed_len)) {
        return SC_ERR_AUTH;
    }

    uint32_t seq = get_be32(frame + 4);
    if (ch->rx_seq >= SEQ_LIMIT) {
        return SC_ERR_EXHAUSTED;
    }
    if (seq != (uint32_t)ch->rx_seq) {
        return SC_ERR_REPLAY;
    }
    if (frame[1] != SC_MSG_TEXT && frame[1] != SC_MSG_BYE) {
        return SC_ERR_PROTOCOL;
    }

    if (payload_len > 0) {
        memcpy(out, frame + SC_HEADER_BYTES, payload_len);
    }
    speck64_128_ctr(&ch->rx_cipher, seq, out, payload_len);

    ch->rx_seq++;
    *type = (sc_msg_type)frame[1];
    *len = payload_len;
    return SC_OK;
}

/* ---- network I/O ------------------------------------------------------- */

sc_status sc_send(sc_channel *ch, sc_msg_type type, const uint8_t *msg, size_t len) {
    uint8_t frame[SC_MAX_FRAME];
    size_t frame_len = 0;

    sc_status status = sc_seal(ch, type, msg, len, frame, &frame_len);
    if (status == SC_OK) {
        if (ch->trace) {
            ch->trace("sent", frame, frame_len);
        }
        status = write_full(ch->fd, frame, frame_len);
    }
    OPENSSL_cleanse(frame, sizeof(frame));
    return status;
}

sc_status sc_recv(sc_channel *ch, sc_msg_type *type, uint8_t *out, size_t cap, size_t *len) {
    uint8_t frame[SC_MAX_FRAME];

    sc_status status = read_full(ch->fd, frame, SC_HEADER_BYTES);
    if (status != SC_OK) {
        return status;
    }
    if (frame[0] != SC_PROTOCOL_VERSION) {
        return SC_ERR_PROTOCOL;
    }
    size_t payload_len = get_be16(frame + 2);
    if (payload_len > SC_MAX_PAYLOAD) {
        return SC_ERR_PROTOCOL;
    }

    status = read_full(ch->fd, frame + SC_HEADER_BYTES, payload_len + SC_TAG_BYTES);
    if (status == SC_EOF) {
        status = SC_ERR_PROTOCOL; /* connection dropped mid-frame */
    }
    if (status == SC_OK) {
        size_t frame_len = SC_HEADER_BYTES + payload_len + SC_TAG_BYTES;
        if (ch->trace) {
            ch->trace("received", frame, frame_len);
        }
        status = sc_open(ch, frame, frame_len, type, out, cap, len);
    }
    return status;
}
