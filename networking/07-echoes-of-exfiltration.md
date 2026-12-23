[← All write-ups](../README.md)

# 07. Echoes of Exfiltration (Networking)

Event: ASEAN StarQuest CTF 2026 | Category: Networking | Difficulty: Medium | Points: 200 | Date solved: 2026-12-19

## First Look (and a Quick Wrong Turn)

Given the title "Echoes of Exfiltration" and a prompt mentioning "diagnostic traffic", I opened `capture.pcap` (from `echoes-of-exfiltration.zip`) expecting ICMP pings. There were zero ICMP packets and zero TCP packets. Every single one of the 11,088 packets was DNS (`UDP/53`, split evenly into 5,544 queries and 5,544 responses) between 50 internal hosts (`192.168.10.10` through `192.168.10.59`) and the local resolver `192.168.10.2`.

Grouping queries by base domain immediately made four external domains jump out, all queried only by `192.168.10.45` (MAC `00:50:56:b8:41:a2`) and all resolving to `198.51.100.53` (`TTL=300`):

- `telemetry.ns-edge-sync.com` (39 queries)
- `telemetry.ns-edge-synk.com` (3 queries)
- `telemetry.ns-edge-sync.org` (1 query)
- `telemetry.ns-edge-sync.net` (1 query)

I spent a couple minutes chasing a distraction on `192.168.10.45` because it also had roughly twice as many normal DNS lookups as other hosts (217 vs around 110) and 15 `*.corp.internal.local` NXDOMAINs. Turned out two MAC addresses were using that IP (`00:50:56:b8:41:a2` for the exfil machine and `00:50:56:b8:2d:a1` for ordinary background traffic), so those extra lookups were just noise.

## Unpacking the DNS Channel

Looking closely at the subdomains going to `telemetry.ns-edge-sync.com`, every query followed one of two formats:

```text
<session_id>.syn.<seed_hex>.<crc8>.telemetry.ns-edge-sync.com
<session_id>.<seq_hex>.<base32_payload>.<crc8>.telemetry.ns-edge-sync.com
```

Packet `#1004` (`t=1762770240.000000`) starts session `a7f2` with a handshake:

```text
a7f2.syn.c4f9a12b.05.telemetry.ns-edge-sync.com
```

After that come 33 data queries for session `a7f2`, carrying 4-hex-digit sequence numbers `0000` through `001a` (27 unique chunks sent out of order), lowercase unpadded RFC 4648 Base32 payloads (32 chars = 20 bytes for `0000` through `0019`, 20 chars = 12 bytes for the final chunk `001a`, adding up to 532 bytes), and a 2-hex-digit trailing checksum.

The other 10 queries had random `bXXX` session IDs (`b704`, `b754`, `b338`, `b674`, `b350`, `b195`, `b792`, `b242`, `b125`, `b132`) scattered across `.com`, `.org`, `.net`, and typosquatted `ns-edge-synk.com` as decoys.

Six `a7f2` chunks (`0002`, `0007`, `000c`, `0011`, `0015`, `0018`) appeared twice with the exact same Base32 string but two different checksum bytes. Checking the pairs, `tag1 ^ tag2` was `0xa5` every single time, meaning one copy was a simulated corrupted retransmission. Testing standard CRC-8 algorithms against the ASCII Base32 strings matched CRC-8/MAXIM (poly `0x31`, reflected `0x8c`, init `0x00`, xorout `0x00`):

- Data chunks: `crc8_maxim(payload.encode()) == tag`
- Handshake: `crc8_maxim(f"syn.{seed}".encode()) == 0x05`

Validating CRC-8/MAXIM filtered out all six corrupted duplicates, and Base32-decoding the 27 sorted chunks produced 532 bytes of high-entropy data (7.62 bits/byte).

## Cracking the Payload Encryption

Now I had 532 encrypted bytes and the 4-byte hex seed `c4f9a12b` from the `syn` packet.

My first batch of guesses went nowhere. I tried decrypting the full 532-byte blob at once using `c4f9a12b` with repeating 4-byte XOR, RC4, LCG/xorshift PRNGs, AES-CTR/CBC, and SHA-256 counter mode, and none of them gave a valid file header.

Since the data was split into numbered chunks, I tried deriving a separate keystream per chunk by hashing the seed and sequence number together:

```python
keystream = hashlib.sha256(f"{seed}:{seq_i}".encode()).digest()
plaintext_chunk = bytes(b ^ keystream[j] for j, b in enumerate(chunk))
```

Right away, the output started with `1f 8b 08`, the gzip magic bytes. Joining all 27 decrypted chunks gave a clean 532-byte `.tar.gz` archive containing `confidential_report.txt` (526 bytes):

```text
# CONFIDENTIAL ARCHIVE: APEX DYNAMICS FIRMWARE v4.12
# EXFILTRATION RECORD: STAGE 3
Target System: Turbine-Control-ECU-09
Security Clearance: TOP SECRET // NOFORN

[!] FIRMWARE INTEGRITY CHECKSUM
SHA256: 3b94a8f108d4b3c004a80e461fbf30cfbf4c2be389a912bbdbcb54261d7b3044

[+] SECURITY OVERRIDE & RECOVERY TOKEN:
FLAG: AJCCBC{...}

[+] ENGINEERING NOTES:
Bootloader secure boot bypass key confirmed working across hardware rev 2.1.
Do not distribute via insecure channels.
```

## The Script ([`echoes-of-exfiltration/solve.py`](echoes-of-exfiltration/solve.py))

```python
import base64
import hashlib
import io
import struct
import sys
import tarfile


def crc8_maxim(buf: bytes) -> int:
    crc = 0
    for b in buf:
        crc ^= b
        for _ in range(8):
            crc = ((crc >> 1) ^ 0x8C) if (crc & 1) else (crc >> 1)
    return crc


def decode_dns_name(buf: bytes, offset: int) -> str:
    labels = []
    while offset < len(buf):
        length = buf[offset]
        if length == 0:
            break
        if (length & 0xC0) == 0xC0:
            offset = ((length & 0x3F) << 8) | buf[offset + 1]
        else:
            offset += 1
            labels.append(buf[offset : offset + length].decode("latin1"))
            offset += length
    return ".".join(labels)


def b32decode_unpadded(s: str) -> bytes:
    s = s.upper()
    return base64.b32decode(s + "=" * ((-len(s)) % 8))


def main() -> None:
    with open(sys.argv[1], "rb") as f:
        data = f.read()

    pos = 24
    session_id = None
    seed = None
    chunks = {}

    while pos + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack("<IIII", data[pos : pos + 16])
        pkt = data[pos + 16 : pos + 16 + incl_len]
        pos += 16 + incl_len

        ip = pkt[14:]
        ihl = (ip[0] & 0x0F) * 4
        dns = ip[ihl + 8 :]
        _, flags = struct.unpack("!HH", dns[:4])
        if (flags >> 15) & 1:
            continue

        qname = decode_dns_name(dns, 12)
        if not qname.endswith(".telemetry.ns-edge-sync.com"):
            continue

        parts = qname.split(".")
        sess, seq, payload, tag_hex = parts[0], parts[1], parts[2], parts[3]
        tag = int(tag_hex, 16)

        if seq == "syn" and crc8_maxim(f"syn.{payload}".encode()) == tag:
            session_id = sess
            seed = payload
        elif sess == session_id and seq != "syn":
            if crc8_maxim(payload.encode()) == tag:
                chunks[int(seq, 16)] = b32decode_unpadded(payload)

    decrypted = bytearray()
    for seq_i in sorted(chunks):
        keystream = hashlib.sha256(f"{seed}:{seq_i}".encode()).digest()
        decrypted.extend(b ^ keystream[j] for j, b in enumerate(chunks[seq_i]))

    with tarfile.open(fileobj=io.BytesIO(decrypted), mode="r:gz") as tf:
        for member in tf.getmembers():
            extracted = tf.extractfile(member)
            if extracted:
                print(f"--- {member.name} ({member.size} bytes) ---")
                print(extracted.read().decode("utf-8", errors="replace"))


if __name__ == "__main__":
    main()
```

## Flag

`AJCCBC{dns_subd0m41n_c0v3rt_3xf1l-f346038e59d23622173734bc6312b5f9}`

## Takeaway

When a chunked exfiltration protocol hands you a seed and sequence numbers, and whole-stream decryption doesn't work, try deriving a per-chunk key like `SHA-256(f"{seed}:{seq}")`. Also, CRC checks on duplicate chunks make it easy to drop corrupted decoys before reassembling.
