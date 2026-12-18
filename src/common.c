#include "common.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>

volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

void install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* no SA_RESTART: blocking calls return EINTR so we can exit cleanly */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    signal(SIGPIPE, SIG_IGN);
}

/* ---- status messages --------------------------------------------------- */

static int use_color(void) {
    static int cached = -1;
    if (cached < 0) {
        const char *no_color = getenv("NO_COLOR");
        cached = isatty(STDERR_FILENO) && (no_color == NULL || no_color[0] == '\0');
    }
    return cached;
}

__attribute__((format(printf, 3, 0)))
static void say(const char *color, const char *tag, const char *fmt, va_list ap) {
    if (use_color()) {
        fprintf(stderr, "\033[%sm%s\033[0m ", color, tag);
    } else {
        fprintf(stderr, "%s ", tag);
    }
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
}

#define DEFINE_SAY(name, color, tag)                                                                         \
    void name(const char *fmt, ...) {                                                                        \
        va_list ap;                                                                                          \
        va_start(ap, fmt);                                                                                   \
        say(color, tag, fmt, ap);                                                                            \
        va_end(ap);                                                                                          \
    }

DEFINE_SAY(say_info, "36", "[*]")
DEFINE_SAY(say_ok, "32", "[+]")
DEFINE_SAY(say_warn, "33", "[!]")
DEFINE_SAY(say_error, "31", "[x]")

static void timestamp(char out[16]) {
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(out, 16, "%H:%M:%S", &tm);
}

/* ---- keys -------------------------------------------------------------- */

static int hex_value(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int parse_hex_key(const char *text, uint8_t key[SC_PSK_BYTES]) {
    size_t digits = 0;
    int high = 0;

    for (const char *p = text; *p != '\0'; p++) {
        if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
            continue;
        }
        int v = hex_value((unsigned char)*p);
        if (v < 0 || digits >= 2 * SC_PSK_BYTES) {
            return -1;
        }
        if (digits % 2 == 0) {
            high = v;
        } else {
            key[digits / 2] = (uint8_t)((high << 4) | v);
        }
        digits++;
    }
    high = 0;
    return digits == 2 * SC_PSK_BYTES ? 0 : -1;
}

static int read_key_file(const char *path, char *text, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        say_error("Cannot open key file %s: %s", path, strerror(errno));
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) == 0 && (st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        say_warn("Key file %s can be read by other users. Run: chmod 600 %s", path, path);
    }

    size_t used = 0;
    int in_comment = 0, at_line_start = 1;
    char chunk[256];
    ssize_t n;
    while ((n = read(fd, chunk, sizeof(chunk))) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            char c = chunk[i];
            if (at_line_start && c == '#') {
                in_comment = 1;
            }
            at_line_start = (c == '\n');
            if (c == '\n') {
                in_comment = 0;
            }
            if (!in_comment) {
                if (used + 1 >= cap) {
                    close(fd);
                    OPENSSL_cleanse(chunk, sizeof(chunk));
                    say_error("Key file %s is too large", path);
                    return -1;
                }
                text[used++] = c;
            }
        }
    }
    OPENSSL_cleanse(chunk, sizeof(chunk));
    close(fd);
    if (n < 0) {
        say_error("Cannot read key file %s: %s", path, strerror(errno));
        return -1;
    }
    text[used] = '\0';
    return 0;
}

static int prompt_key(char *text, size_t cap) {
    int tty = open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (tty < 0) {
        say_error("No key file given (-k) and no terminal to ask for the key on");
        return -1;
    }

    struct termios old_attr, new_attr;
    int have_attr = tcgetattr(tty, &old_attr) == 0;
    if (have_attr) {
        new_attr = old_attr;
        new_attr.c_lflag &= (tcflag_t)~ECHO;
        new_attr.c_lflag |= ECHONL;
        tcsetattr(tty, TCSAFLUSH, &new_attr);
    }

    const char *prompt = "Enter the shared key (64 hex digits, input hidden): ";
    if (write(tty, prompt, strlen(prompt)) < 0) {
        /* The prompt is a courtesy; reading still works. */
    }

    size_t used = 0;
    int ok = 0;
    char c;
    ssize_t n;
    while ((n = read(tty, &c, 1)) == 1) {
        if (c == '\n') {
            ok = 1;
            break;
        }
        if (used + 1 < cap) {
            text[used++] = c;
        }
    }
    text[used] = '\0';
    c = 0;

    if (have_attr) {
        tcsetattr(tty, TCSAFLUSH, &old_attr);
    }
    close(tty);
    if (!ok) {
        say_error("No key entered");
        return -1;
    }
    return 0;
}

int load_key(const char *path, uint8_t key[SC_PSK_BYTES]) {
    char text[4096];
    int rc = path != NULL ? read_key_file(path, text, sizeof(text)) : prompt_key(text, sizeof(text));
    if (rc == 0 && parse_hex_key(text, key) != 0) {
        say_error("The key must be exactly 64 hex digits (256 bits). Create one with: speck_keygen");
        rc = -1;
    }
    OPENSSL_cleanse(text, sizeof(text));
    return rc;
}

/* ---- safe printing ----------------------------------------------------- */

/* Length of a valid, printable UTF-8 sequence at p, or 0. */
static size_t printable_utf8(const uint8_t *p, size_t avail) {
    uint32_t cp;
    size_t len;

    if (p[0] >= 0x20 && p[0] < 0x7f) {
        return 1;
    }
    if (p[0] >= 0xc2 && p[0] <= 0xdf) {
        len = 2;
        cp = p[0] & 0x1f;
    } else if (p[0] >= 0xe0 && p[0] <= 0xef) {
        len = 3;
        cp = p[0] & 0x0f;
    } else if (p[0] >= 0xf0 && p[0] <= 0xf4) {
        len = 4;
        cp = p[0] & 0x07;
    } else {
        return 0;
    }
    if (len > avail) {
        return 0;
    }
    for (size_t i = 1; i < len; i++) {
        if ((p[i] & 0xc0) != 0x80) {
            return 0;
        }
        cp = (cp << 6) | (p[i] & 0x3f);
    }

    static const uint32_t min_for_len[] = {0, 0, 0x80, 0x800, 0x10000};
    if (cp < min_for_len[len] || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
        return 0; /* overlong, out of range or surrogate */
    }
    if (cp >= 0x80 && cp <= 0x9f) {
        return 0; /* C1 control characters */
    }
    if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
        return 0; /* bidirectional overrides that can disguise text */
    }
    return len;
}

void print_safe(const uint8_t *text, size_t len) {
    size_t i = 0;
    while (i < len) {
        size_t n = printable_utf8(text + i, len - i);
        if (n > 0) {
            fwrite(text + i, 1, n, stdout);
            i += n;
        } else {
            printf("\\x%02x", text[i]);
            i++;
        }
    }
}

void trace_frame(const char *direction, const uint8_t *frame, size_t len) {
    fprintf(stderr, "    %s frame (%zu bytes): ", direction, len);
    for (size_t i = 0; i < len; i++) {
        fprintf(stderr, "%02x", frame[i]);
    }
    fputc('\n', stderr);
}

/* ---- networking -------------------------------------------------------- */

int tcp_listen(const char *host, const char *port) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0) {
        say_error("Cannot use address %s port %s: %s", host ? host : "(any)", port, gai_strerror(rc));
        return -1;
    }

    /*
        For "any address", try IPv6 first: one dual-stack socket then
        accepts both IPv6 and IPv4 clients. Fall back to the other entries
        when IPv6 is not available.
    */
    int fd = -1, last_errno = 0;
    for (int pass = 0; pass < 2 && fd < 0; pass++) {
        for (struct addrinfo *ai = res; ai != NULL && fd < 0; ai = ai->ai_next) {
            int is_v6 = ai->ai_family == AF_INET6;
            if (host == NULL && (pass == 0) != is_v6) {
                continue;
            }
            if (host != NULL && pass == 1) {
                break;
            }
            fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
            if (fd < 0) {
                last_errno = errno;
                continue;
            }
            int on = 1, off = 0;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
            if (is_v6) {
                setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
            }
            if (bind(fd, ai->ai_addr, ai->ai_addrlen) != 0 || listen(fd, 1) != 0) {
                last_errno = errno;
                close(fd);
                fd = -1;
            }
        }
    }
    if (fd < 0) {
        say_error("Cannot listen on port %s: %s", port, strerror(last_errno));
    }
    freeaddrinfo(res);
    return fd;
}

int tcp_connect(const char *host, const char *port) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0) {
        say_error("Cannot find %s: %s", host, gai_strerror(rc));
        return -1;
    }

    int fd = -1, last_errno = 0;
    for (struct addrinfo *ai = res; ai != NULL && !g_stop; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        last_errno = errno;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0 && !g_stop) {
        say_warn("Cannot connect to %s port %s: %s", host, port, strerror(last_errno));
    }
    if (fd >= 0) {
        int on = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    }
    return fd;
}

void describe_peer(int fd, char *out, size_t out_len) {
    struct sockaddr_storage ss;
    socklen_t ss_len = sizeof(ss);
    char host[NI_MAXHOST], serv[NI_MAXSERV];

    if (getpeername(fd, (struct sockaddr *)&ss, &ss_len) != 0 ||
        getnameinfo((struct sockaddr *)&ss, ss_len, host, sizeof(host), serv, sizeof(serv),
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        snprintf(out, out_len, "unknown address");
        return;
    }
    const char *shown = host;
    if (strncmp(host, "::ffff:", 7) == 0) {
        shown = host + 7; /* IPv4 client on a dual-stack socket */
    }
    if (strchr(shown, ':') != NULL) {
        snprintf(out, out_len, "[%s]:%s", shown, serv);
    } else {
        snprintf(out, out_len, "%s:%s", shown, serv);
    }
}

void set_socket_timeout(int fd, int seconds) {
    struct timeval tv = {.tv_sec = seconds, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/* ---- interactive session ----------------------------------------------- */

static void print_help(const char *peer_name) {
    say_info("Type a message and press Enter to send it to the %s.", peer_name);
    say_info("Commands: /help shows this text, /quit ends the session and exits (Ctrl-D and Ctrl-C work too).");
    say_info("Messages can be up to %d bytes.", SC_MAX_PAYLOAD);
}

/* Returns 1 to keep going, 0 if the session is over, -1 to quit the program. */
static int handle_line(sc_channel *ch, const char *peer_name, char *line, size_t len) {
    while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == ' ')) {
        len--;
    }
    if (len == 0) {
        return 1;
    }
    line[len] = '\0';

    if (line[0] == '/') {
        if (strcmp(line, "/quit") == 0 || strcmp(line, "/exit") == 0) {
            return -1;
        }
        if (strcmp(line, "/help") == 0) {
            print_help(peer_name);
            return 1;
        }
        if (strncmp(line, "//", 2) != 0) {
            say_warn("Unknown command %s. Type /help for the list, or start with // to send a line beginning with /.",
                     line);
            return 1;
        }
        line++; /* "//text" sends "/text" */
        len--;
    }

    sc_status status = sc_send(ch, SC_MSG_TEXT, (const uint8_t *)line, len);
    if (status != SC_OK) {
        say_error("Could not send: %s", sc_strerror(status));
        return 0;
    }
    char ts[16];
    timestamp(ts);
    if (use_color()) {
        fprintf(stderr, "\033[2m[%s] sent to %s (%zu bytes)\033[0m\n", ts, peer_name, len);
    } else {
        fprintf(stderr, "[%s] sent to %s (%zu bytes)\n", ts, peer_name, len);
    }
    return 1;
}

int run_session(sc_channel *ch, const char *peer_name) {
    char line[SC_MAX_PAYLOAD + 1];
    size_t used = 0;
    int too_long = 0, stdin_open = 1;
    int result = 0; /* 1 = quit the program */

    print_help(peer_name);

    while (!g_stop) {
        struct pollfd fds[2] = {
            {.fd = ch->fd, .events = POLLIN},
            {.fd = stdin_open ? STDIN_FILENO : -1, .events = POLLIN},
        };
        if (poll(fds, 2, -1) < 0) {
            if (errno == EINTR) {
                continue;
            }
            say_error("poll failed: %s", strerror(errno));
            break;
        }

        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            uint8_t msg[SC_MAX_PAYLOAD];
            size_t msg_len = 0;
            sc_msg_type type;
            sc_status status = sc_recv(ch, &type, msg, sizeof(msg), &msg_len);
            if (status == SC_EOF) {
                say_warn("The %s disconnected.", peer_name);
                break;
            }
            if (status != SC_OK) {
                say_error("Closing the session: %s", sc_strerror(status));
                break;
            }
            if (type == SC_MSG_BYE) {
                say_info("The %s ended the session.", peer_name);
                break;
            }
            char ts[16];
            timestamp(ts);
            if (use_color()) {
                printf("\033[1m[%s] %s:\033[0m ", ts, peer_name);
            } else {
                printf("[%s] %s: ", ts, peer_name);
            }
            print_safe(msg, msg_len);
            putchar('\n');
            fflush(stdout);
            OPENSSL_cleanse(msg, sizeof(msg));
        }

        if (stdin_open && (fds[1].revents & (POLLIN | POLLHUP))) {
            char chunk[512];
            ssize_t n = read(STDIN_FILENO, chunk, sizeof(chunk));
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n <= 0) {
                /* End of input: send what is left, then quit. */
                if (used > 0 && !too_long) {
                    handle_line(ch, peer_name, line, used);
                }
                result = 1;
                break;
            }
            int verdict = 1;
            for (ssize_t i = 0; i < n && verdict == 1; i++) {
                if (chunk[i] != '\n') {
                    if (used < SC_MAX_PAYLOAD) {
                        line[used++] = chunk[i];
                    } else {
                        too_long = 1;
                    }
                    continue;
                }
                if (too_long) {
                    say_warn("That message is longer than %d bytes and was not sent.", SC_MAX_PAYLOAD);
                } else {
                    verdict = handle_line(ch, peer_name, line, used);
                }
                used = 0;
                too_long = 0;
            }
            OPENSSL_cleanse(chunk, sizeof(chunk));
            if (verdict == 0) {
                break;
            }
            if (verdict < 0) {
                result = 1;
                break;
            }
        }
    }

    if (g_stop) {
        result = 1;
    }
    if (result == 1) {
        /* Tell the other side we are leaving on purpose; ignore errors. */
        sc_send(ch, SC_MSG_BYE, NULL, 0);
    }
    OPENSSL_cleanse(line, sizeof(line));
    return result;
}
