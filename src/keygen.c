/*
    Creates a random 256-bit shared key for speck_gcs and speck_uav.
*/

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include "channel.h"
#include "common.h"

static void usage(FILE *out) {
    fprintf(out,
            "Usage: speck_keygen [-f] FILE\n"
            "\n"
            "Creates FILE holding a new random 256-bit key, readable only by you.\n"
            "Copy the same file to the GCS and the UAV over a channel you trust\n"
            "(for example scp or a USB stick), then start them with -k FILE.\n"
            "\n"
            "Options:\n"
            "  -f, --force    replace FILE if it already exists\n"
            "  -h, --help     show this help\n");
}

int main(int argc, char **argv) {
    int force = 0;
    static const struct option long_opts[] = {
        {"force", no_argument, NULL, 'f'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "fh", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'f': force = 1; break;
        case 'h': usage(stdout); return 0;
        default: usage(stderr); return 2;
        }
    }
    if (optind + 1 != argc) {
        usage(stderr);
        return 2;
    }
    const char *path = argv[optind];

    uint8_t key[SC_PSK_BYTES];
    if (RAND_bytes(key, sizeof(key)) != 1) {
        say_error("Could not get random bytes from the system");
        return 1;
    }

    char text[128 + 2 * SC_PSK_BYTES];
    int prefix = snprintf(text, sizeof(text), "# Speck GCS/UAV shared key. Keep it secret.\n");
    for (size_t i = 0; i < SC_PSK_BYTES; i++) {
        snprintf(text + prefix + 2 * i, 3, "%02x", key[i]);
    }
    size_t len = (size_t)prefix + 2 * SC_PSK_BYTES;
    text[len++] = '\n';
    OPENSSL_cleanse(key, sizeof(key));

    int flags = O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | (force ? O_TRUNC : O_EXCL);
    int fd = open(path, flags, 0600);
    if (fd < 0) {
        if (errno == EEXIST) {
            say_error("%s already exists. Use -f to replace it.", path);
        } else {
            say_error("Cannot create %s: %s", path, strerror(errno));
        }
        OPENSSL_cleanse(text, sizeof(text));
        return 1;
    }
    fchmod(fd, 0600);

    ssize_t written = write(fd, text, len);
    OPENSSL_cleanse(text, sizeof(text));
    if (written != (ssize_t)len || fsync(fd) != 0 || close(fd) != 0) {
        say_error("Could not write %s: %s", path, strerror(errno));
        return 1;
    }

    say_ok("New key written to %s (readable only by you).", path);
    say_info("Copy this file to both the GCS and the UAV, then run:");
    say_info("  speck_gcs -k %s", path);
    say_info("  speck_uav -k %s -H <GCS address>", path);
    return 0;
}
