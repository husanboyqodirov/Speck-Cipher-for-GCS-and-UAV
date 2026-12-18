/*
    Authenticated, encrypted message channel between the GCS and the UAV.

    Protocol version 2 (see README.md for the full description):

    1. Both sides share a 256-bit pre-shared key (PSK).
    2. Handshake: each side sends a hello with its role and a fresh
       16-byte random nonce. Session keys are derived with
       HKDF-SHA256(PSK, salt = GCS nonce || UAV nonce). Each direction gets
       its own Speck64/128 key and its own HMAC-SHA256 key.
    3. Each side then sends a key confirmation (an HMAC over both hellos),
       so a wrong key is reported straight away instead of as garbage.
    4. Every message is a frame:
           version (1) | type (1) | length (2, big-endian) |
           sequence number (4, big-endian) | ciphertext (length) |
           HMAC-SHA256 tag (32)
       The payload is encrypted with Speck64/128 in CTR mode, using the
       sequence number as the nonce, and the tag covers the header and the
       ciphertext (encrypt-then-MAC). Sequence numbers start at 0 and must
       arrive in order, which stops replayed, dropped or reordered frames.
*/

#ifndef CHANNEL_H
#define CHANNEL_H

#include <stddef.h>
#include <stdint.h>

#include "speck.h"

#define SC_PROTOCOL_VERSION 2
#define SC_PSK_BYTES 32
#define SC_NONCE_BYTES 16
#define SC_MAC_KEY_BYTES 32
#define SC_TAG_BYTES 32
#define SC_HEADER_BYTES 8
#define SC_MAX_PAYLOAD 1024
#define SC_MAX_FRAME (SC_HEADER_BYTES + SC_MAX_PAYLOAD + SC_TAG_BYTES)

typedef enum { SC_ROLE_GCS = 1, SC_ROLE_UAV = 2 } sc_role;

typedef enum {
    SC_MSG_TEXT = 1, /* a command or reply typed by the operator */
    SC_MSG_BYE = 2   /* the sender is closing the session */
} sc_msg_type;

typedef enum {
    SC_OK = 0,
    SC_EOF = -1,           /* the peer closed the connection */
    SC_ERR_IO = -2,        /* network error or timeout */
    SC_ERR_PROTOCOL = -3,  /* malformed frame or unsupported version */
    SC_ERR_AUTH = -4,      /* tag did not verify: tampered data or wrong key */
    SC_ERR_REPLAY = -5,    /* sequence number out of order */
    SC_ERR_TOO_LONG = -6,  /* message longer than SC_MAX_PAYLOAD */
    SC_ERR_CRYPTO = -7,    /* OpenSSL failure */
    SC_ERR_EXHAUSTED = -8  /* sequence numbers used up; reconnect */
} sc_status;

typedef void (*sc_trace_fn)(const char *direction, const uint8_t *frame, size_t len);

typedef struct {
    int fd;
    sc_role role;
    speck64_128_ctx tx_cipher;
    speck64_128_ctx rx_cipher;
    uint8_t tx_mac_key[SC_MAC_KEY_BYTES];
    uint8_t rx_mac_key[SC_MAC_KEY_BYTES];
    uint64_t tx_seq; /* next sequence number to send */
    uint64_t rx_seq; /* next sequence number expected */
    sc_trace_fn trace; /* optional: shows raw frames for demonstrations */
} sc_channel;

/* Human-readable text for a status code. */
const char *sc_strerror(sc_status status);

/* Runs the handshake over a connected socket. On failure the channel is wiped. */
sc_status sc_handshake(sc_channel *ch, int fd, sc_role role, const uint8_t psk[SC_PSK_BYTES]);

/* Sends one message. */
sc_status sc_send(sc_channel *ch, sc_msg_type type, const uint8_t *msg, size_t len);

/*
    Receives one message into out (capacity cap, at least SC_MAX_PAYLOAD).
    Any error other than SC_OK means the session can no longer be trusted
    and must be closed.
*/
sc_status sc_recv(sc_channel *ch, sc_msg_type *type, uint8_t *out, size_t cap, size_t *len);

/* Wipes all key material. Does not close the socket. */
void sc_wipe(sc_channel *ch);

/* Lower-level pieces, exposed for the tests. */
sc_status sc_derive_keys(sc_channel *ch, sc_role role, const uint8_t psk[SC_PSK_BYTES],
                         const uint8_t gcs_nonce[SC_NONCE_BYTES], const uint8_t uav_nonce[SC_NONCE_BYTES]);
sc_status sc_seal(sc_channel *ch, sc_msg_type type, const uint8_t *msg, size_t len, uint8_t *frame,
                  size_t *frame_len);
sc_status sc_open(sc_channel *ch, const uint8_t *frame, size_t frame_len, sc_msg_type *type, uint8_t *out,
                  size_t cap, size_t *len);

#endif
