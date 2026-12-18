# Speck Cipher for GCS and UAV

Developer: Husanboy (후산보이) · Web: https://husanboy.me · Email: husanboy.me@gmail.com

A secure text link between a Ground Control Station (GCS) and an unmanned
aerial or ground vehicle (UAV), written in C for Linux. Hardware used in the
original project: Raspberry Pi, Pixhawk and a GCS computer.

- **Encryption:** the Speck64/128 lightweight block cipher in counter (CTR) mode
- **Integrity and authenticity:** HMAC-SHA256 over every message
- **Fresh keys every session:** derived with HKDF-SHA256 from a shared key and random nonces
- **Protection against replay, reordering, reflection and tampering**
- **TCP networking** over IPv4 or IPv6

On Windows, use Windows Subsystem for Linux.

## Quick start

```sh
# 1. Install a compiler and OpenSSL 3 (Debian, Ubuntu, Raspberry Pi OS)
sudo apt-get update
sudo apt-get install build-essential libssl-dev pkg-config

# 2. Build and run the tests
make
make test

# 3. Create a shared key, then copy speck.key to the UAV over a channel you trust
./bin/speck_keygen speck.key

# 4. On the GCS
./bin/speck_gcs -k speck.key

# 5. On the UAV (use the GCS's IP address or host name)
./bin/speck_uav -k speck.key -H 192.168.1.10
```

Once the two sides connect, type a message on either side and press Enter.
Both sides can send at any time. Type `/help` for commands and `/quit` (or
press Ctrl-D or Ctrl-C) to leave.

```
[+] Secure session with the UAV at 192.168.1.20:51544 is ready.
ARM
[12:00:01] sent to UAV (3 bytes)
[12:00:02] UAV: ARMED, battery 92%
```

## Options

| Program | Option | Meaning |
|---|---|---|
| both | `-k FILE` | Shared key file. Without it, the key is asked for on the terminal (hidden). |
| both | `-p PORT` | TCP port (default 8080). |
| both | `-1` | Exit after one session. The GCS normally waits for the next connection and the UAV reconnects every 3 seconds. |
| both | `-v` | Also print every encrypted frame in hex, useful for demonstrations. |
| `speck_gcs` | `-b ADDRESS` | Listen on one address only, for example the radio link's interface. |
| `speck_uav` | `-H HOST` | GCS host name or IP address (default 127.0.0.1). |
| `speck_keygen` | `-f` | Replace an existing key file. |

`make install` copies the programs to `/usr/local/bin`.

## How the protocol works (version 2)

1. **Shared key.** Both sides hold the same random 256-bit key, created by
   `speck_keygen` and stored in a file readable only by its owner.
2. **Handshake.** Each side sends a hello with its role (GCS or UAV) and a
   fresh 16-byte random nonce. Both derive the session keys with
   `HKDF-SHA256(key, salt = GCS nonce || UAV nonce)`. Each direction gets
   its own Speck64/128 key and its own HMAC-SHA256 key.
3. **Key confirmation.** Each side sends an HMAC over both hellos. If the
   keys differ, both sides report it straight away and close the link.
4. **Messages.** Each message is one frame:

   ```
   version (1) | type (1) | length (2) | sequence number (4) | ciphertext | HMAC-SHA256 tag (32)
   ```

   The payload is encrypted with Speck64/128 in CTR mode, using the sequence
   number as the nonce. The tag covers the header and the ciphertext and is
   checked in constant time before anything is decrypted
   (encrypt-then-MAC). Sequence numbers must arrive in order, so a recorded
   message cannot be played back, and because each direction has its own
   keys, a message cannot be bounced back to its sender.

The Speck implementation follows the designers' paper (27 rounds, full key
schedule) and is checked against its official test vector in `make test`.
Speck uses only additions, rotations and XORs, so its timing does not depend
on the key or the data.

## Security notes

- The shared key protects everything. Keep the key file private
  (`chmod 600`), never commit it, and make a new one if a device is lost.
- Speck64 has a 64-bit block. Keys are new for every session and a session
  is limited to 2^32 messages of up to 1 KB, which keeps well inside its
  safe limits.
- There is no forward secrecy: someone who records the traffic and later
  steals the shared key can decrypt those recordings. A future version
  could add an X25519 key exchange to fix this.
- This is a research and teaching project and has not had an independent
  security audit. For production flight systems, consider MAVLink 2
  message signing together with an established secure transport.

## Project layout

```
src/speck.c, speck.h       Speck64/128 block cipher and CTR mode
src/channel.c, channel.h   handshake, key derivation and message frames
src/common.c, common.h     key files, terminal output, networking, chat loop
src/gcs.c, uav.c           the two programs
src/keygen.c               key file generator
tests/test_main.c          test vectors and protocol tests
```

## Upgrading from version 1

Version 1 (the original `speck_gcs.c` and `speck_uav.c`) is not compatible
with version 2: update both the GCS and the UAV together. Version 1 used a
Speck-like cipher without a key schedule, encrypted each 8-byte block
separately (ECB), and authenticated messages with an HMAC key written in
the source code, so it should no longer be used.

## License

CC0 1.0 Universal. See [LICENSE](LICENSE).
