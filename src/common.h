/* Helpers shared by speck_gcs, speck_uav and speck_keygen. */

#ifndef COMMON_H
#define COMMON_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#include "channel.h"

#define SPECK_TOOLS_VERSION "2.0.0"
#define DEFAULT_PORT "8080"

extern volatile sig_atomic_t g_stop;

/* Ctrl-C and SIGTERM set g_stop; writing to a closed socket no longer kills the program. */
void install_signal_handlers(void);

/* Status output on stderr, with colour only on a terminal and when NO_COLOR is unset. */
void say_info(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void say_ok(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void say_warn(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void say_error(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/*
    Loads the 256-bit key from a file containing 64 hex digits (spaces,
    newlines and lines starting with '#' are ignored). With path == NULL,
    asks for the key on the terminal without echoing it.
    Returns 0 on success.
*/
int load_key(const char *path, uint8_t key[SC_PSK_BYTES]);

/* Parses exactly 64 hex digits, ignoring whitespace. Returns 0 on success. */
int parse_hex_key(const char *text, uint8_t key[SC_PSK_BYTES]);

/* Writes text to stdout, showing control characters and invalid UTF-8 as \xNN escapes. */
void print_safe(const uint8_t *text, size_t len);

/* Prints a frame in hex on stderr (used by --verbose). */
void trace_frame(const char *direction, const uint8_t *frame, size_t len);

/* Returns a listening socket, or -1. host may be NULL for all interfaces. */
int tcp_listen(const char *host, const char *port);

/* Returns a connected socket, or -1. */
int tcp_connect(const char *host, const char *port);

/* Formats the address of a connected peer as "host:port" or "[v6]:port". */
void describe_peer(int fd, char *out, size_t out_len);

/* Limits how long a silent peer can stall a read or a write. */
void set_socket_timeout(int fd, int seconds);

/*
    Interactive session: lines typed on stdin are sent to the peer, and
    messages from the peer are printed as they arrive, in both directions
    at once. Returns 1 if the operator asked to quit the program (/quit or
    end of input), 0 if the session ended for another reason.
*/
int run_session(sc_channel *ch, const char *peer_name);

#endif
