/*
    Developer: Husanboy (후산보이)
    Web: https://husanboy.me
    Repository: https://github.com/husanboyqodirov/Speck-Cipher-for-GCS-and-UAV

    Ground Control Station side of the secure link. Waits for the UAV to
    connect, authenticates it with the shared key, and then exchanges
    encrypted, authenticated messages with it.
*/

#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "channel.h"
#include "common.h"

#define HANDSHAKE_TIMEOUT_SECONDS 10

static void usage(FILE *out) {
    fprintf(out,
            "Usage: speck_gcs [options]\n"
            "\n"
            "Ground Control Station: waits for the UAV to connect, then sends\n"
            "commands and shows replies over an encrypted, authenticated link.\n"
            "\n"
            "Options:\n"
            "  -k, --key FILE       read the shared key from FILE (default: ask for it)\n"
            "  -b, --bind ADDRESS   listen on this address only (default: all addresses)\n"
            "  -p, --port PORT      TCP port to listen on (default: %s)\n"
            "  -1, --once           exit after the first session instead of waiting again\n"
            "  -v, --verbose        also print every encrypted frame in hex\n"
            "  -h, --help           show this help\n"
            "  -V, --version        show the version\n"
            "\n"
            "Create a key with speck_keygen and copy the same file to the UAV.\n",
            DEFAULT_PORT);
}

int main(int argc, char **argv) {
    const char *key_path = NULL, *bind_host = NULL, *port = DEFAULT_PORT;
    int once = 0, verbose = 0;

    static const struct option long_opts[] = {
        {"key", required_argument, NULL, 'k'},  {"bind", required_argument, NULL, 'b'},
        {"port", required_argument, NULL, 'p'}, {"once", no_argument, NULL, '1'},
        {"verbose", no_argument, NULL, 'v'},    {"help", no_argument, NULL, 'h'},
        {"version", no_argument, NULL, 'V'},    {NULL, 0, NULL, 0},
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "k:b:p:1vhV", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'k': key_path = optarg; break;
        case 'b': bind_host = optarg; break;
        case 'p': port = optarg; break;
        case '1': once = 1; break;
        case 'v': verbose = 1; break;
        case 'h': usage(stdout); return 0;
        case 'V': printf("speck_gcs %s (protocol v%d)\n", SPECK_TOOLS_VERSION, SC_PROTOCOL_VERSION); return 0;
        default: usage(stderr); return 2;
        }
    }
    if (optind != argc) {
        usage(stderr);
        return 2;
    }

    install_signal_handlers();

    uint8_t psk[SC_PSK_BYTES];
    if (load_key(key_path, psk) != 0) {
        return 1;
    }

    int listen_fd = tcp_listen(bind_host, port);
    if (listen_fd < 0) {
        OPENSSL_cleanse(psk, sizeof(psk));
        return 1;
    }

    int exit_code = 0;
    while (!g_stop) {
        say_info("Waiting for the UAV on port %s... (Ctrl-C to stop)", port);
        int fd = accept(listen_fd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            say_error("accept failed: %s", strerror(errno));
            exit_code = 1;
            break;
        }

        char peer[128];
        describe_peer(fd, peer, sizeof(peer));
        say_info("Connection from %s, checking its key...", peer);

        set_socket_timeout(fd, HANDSHAKE_TIMEOUT_SECONDS);
        sc_channel ch;
        memset(&ch, 0, sizeof(ch));
        ch.trace = verbose ? trace_frame : NULL;

        sc_status status = sc_handshake(&ch, fd, SC_ROLE_GCS, psk);
        if (status != SC_OK) {
            say_error("Rejected %s: %s", peer, sc_strerror(status));
            close(fd);
            if (once) {
                exit_code = 1;
                break;
            }
            continue;
        }

        say_ok("Secure session with the UAV at %s is ready.", peer);
        int quit = run_session(&ch, "UAV");
        sc_wipe(&ch);
        shutdown(fd, SHUT_RDWR);
        close(fd);
        say_info("Session with %s closed.", peer);
        if (quit || once) {
            break;
        }
    }

    close(listen_fd);
    OPENSSL_cleanse(psk, sizeof(psk));
    return exit_code;
}
