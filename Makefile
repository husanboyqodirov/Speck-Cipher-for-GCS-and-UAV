# Build the Speck GCS/UAV tools.
#
#   make            build bin/speck_gcs, bin/speck_uav and bin/speck_keygen
#   make test       build and run the tests
#   make asan       run the tests with AddressSanitizer and UBSan
#   make install    copy the programs to $(PREFIX)/bin (default /usr/local)
#   make clean      remove build output
#
# Needs a C compiler and OpenSSL 3 (Debian/Ubuntu/Raspberry Pi OS: libssl-dev).

CC         ?= cc
PKG_CONFIG ?= pkg-config
PREFIX     ?= /usr/local

CRYPTO_CFLAGS := $(shell $(PKG_CONFIG) --cflags libcrypto 2>/dev/null)
CRYPTO_LIBS   := $(shell $(PKG_CONFIG) --libs libcrypto 2>/dev/null || echo -lcrypto)

# CFLAGS and LDFLAGS are yours to override; the flags below are always used.
CFLAGS  ?= -O2 -g
LDFLAGS ?=
REQUIRED_CFLAGS := -std=c11 -D_GNU_SOURCE \
          -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wvla -Wstrict-prototypes \
          -fstack-protector-strong -fPIE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 \
          $(CRYPTO_CFLAGS)
REQUIRED_LDFLAGS := -pie -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
ALL_CFLAGS  = $(REQUIRED_CFLAGS) $(CFLAGS)
ALL_LDFLAGS = $(REQUIRED_LDFLAGS) $(LDFLAGS)
LDLIBS += $(CRYPTO_LIBS)

BUILD := build
BIN   := bin

CORE_SRC := src/speck.c src/channel.c src/common.c
CORE_OBJ := $(CORE_SRC:src/%.c=$(BUILD)/%.o)
PROGRAMS := $(BIN)/speck_gcs $(BIN)/speck_uav $(BIN)/speck_keygen

.PHONY: all test asan install uninstall clean

all: $(PROGRAMS)

$(BUILD) $(BIN):
	mkdir -p $@

$(BUILD)/%.o: src/%.c src/*.h | $(BUILD)
	$(CC) $(ALL_CFLAGS) -Isrc -c $< -o $@

$(BUILD)/test_main.o: tests/test_main.c src/*.h | $(BUILD)
	$(CC) $(ALL_CFLAGS) -Isrc -c $< -o $@

$(BIN)/speck_gcs: $(BUILD)/gcs.o $(CORE_OBJ) | $(BIN)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/speck_uav: $(BUILD)/uav.o $(CORE_OBJ) | $(BIN)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/speck_keygen: $(BUILD)/keygen.o $(CORE_OBJ) | $(BIN)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) $^ -o $@ $(LDLIBS)

$(BIN)/speck_tests: $(BUILD)/test_main.o $(CORE_OBJ) | $(BIN)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) $^ -o $@ $(LDLIBS)

test: $(BIN)/speck_tests
	./$(BIN)/speck_tests

asan:
	$(MAKE) clean
	$(MAKE) test CFLAGS="-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all" \
	        LDFLAGS="-fsanitize=address,undefined"

install: all
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(PROGRAMS) $(DESTDIR)$(PREFIX)/bin/

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/speck_gcs $(DESTDIR)$(PREFIX)/bin/speck_uav $(DESTDIR)$(PREFIX)/bin/speck_keygen

clean:
	rm -rf $(BUILD) $(BIN)
