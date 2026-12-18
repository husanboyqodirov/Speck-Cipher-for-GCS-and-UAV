/*
    Developer: Husanboy (후산보이)
    Web: https://husanboy.me
    Repository: https://github.com/husanboyqodirov/Speck-Cipher-for-GCS-and-UAV

    UAV side of the secure link. Connects to the Ground Control Station,
    authenticates with the shared key, and then exchanges encrypted,
    authenticated messages with it. If the link drops, it reconnects.
*/

#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "channel.h"
#include "common.h"

#define DEFAULT_HOST "127.0.0.1"
#define IO_TIMEOUT_SECONDS 10
#define RETRY_SECONDS 3

static void usage(FILE *out) {
    fprintf(out,
            "Usage: speck_uav [options]\n"
            "\n"
            "UAV: connects to the Ground Control Station, then sends replies and\n"
            "shows commands over an encrypted, authenticated link.\n"
            "\n"
            "Options:\n"
            "  -k, --key FILE       read the shared key from FILE (default: ask for it)\n"
            "  -H, --host HOST      GCS host name or IP address (default: %s)\n"
            "  -p, --port PORT      GCS TCP port (default: %s)\n"
            "  -1, --once           do not reconnect when the link drops\n"
            "  -v, --verbose        also print every encrypted frame in hex\n"
            "  -h, --help           show this help\n"
            "  -V, --version        show the version\n"
            "\n"
            "Use the same key file as the GCS (create it with speck_keygen).\n",
            DEFAULT_HOST, DEFAULT_PORT);
}

static void wait_before_retry(void) {
    say_info("Trying again in %d seconds... (Ctrl-C to stop)", RETRY_SECONDS);
    struct timespec ts = {.tv_sec = RETRY_SECONDS, .tv_nsec = 0};
    nanosleep(&ts, NULL); /* Ctrl-C interrupts the wait */
}

int main(int argc, char **argv) {
    const char *key_path = NULL, *host = DEFAULT_HOST, *port = DEFAULT_PORT;
    int once = 0, verbose = 0;

    static const struct option long_opts[] = {
        {"key", required_argument, NULL, 'k'},  {"host", required_argument, NULL, 'H'},
        {"port", required_argument, NULL, 'p'}, {"once", no_argument, NULL, '1'},
        {"verbose", no_argument, NULL, 'v'},    {"help", no_argument, NULL, 'h'},
        {"version", no_argument, NULL, 'V'},    {NULL, 0, NULL, 0},
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "k:H:p:1vhV", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'k': key_path = optarg; break;
        case 'H': host = optarg; break;
        case 'p': port = optarg; break;
        case '1': once = 1; break;
        case 'v': verbose = 1; break;
        case 'h': usage(stdout); return 0;
        case 'V': printf("speck_uav %s (protocol v%d)\n", SPECK_TOOLS_VERSION, SC_PROTOCOL_VERSION); return 0;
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

    int exit_code = 0;
    while (!g_stop) {
        say_info("Connecting to the GCS at %s port %s...", host, port);
        int fd = tcp_connect(host, port);
        if (fd < 0) {
            if (once || g_stop) {
                exit_code = g_stop ? 0 : 1;
                break;
            }
            wait_before_retry();
            continue;
        }

        set_socket_timeout(fd, IO_TIMEOUT_SECONDS);
        sc_channel ch;
        memset(&ch, 0, sizeof(ch));
        ch.trace = verbose ? trace_frame : NULL;

        sc_status status = sc_handshake(&ch, fd, SC_ROLE_UAV, psk);
        if (status != SC_OK) {
            say_error("Could not set up a secure session: %s", sc_strerror(status));
            close(fd);
            if (status == SC_ERR_AUTH || status == SC_ERR_PROTOCOL) {
                /* Retrying will not fix a wrong key or a version mismatch. */
                say_error("Check that the GCS and the UAV use the same key file and program version.");
                exit_code = 1;
                break;
            }
            if (once) {
                exit_code = 1;
                break;
            }
            wait_before_retry();
            continue;
        }

        say_ok("Secure session with the GCS is ready.");
        int quit = run_session(&ch, "GCS");
        sc_wipe(&ch);
        shutdown(fd, SHUT_RDWR);
        close(fd);
        if (quit || once) {
            break;
        }
        wait_before_retry();
    }

    OPENSSL_cleanse(psk, sizeof(psk));
    return exit_code;
}
