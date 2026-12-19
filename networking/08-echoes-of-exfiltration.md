[← All write-ups](../README.md)

# 08. Echoes of Exfiltration (Networking)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Networking | **Difficulty:** <!-- TODO: easy/medium/hard --> | **Points:** <!-- TODO --> | **Date solved:** 2026-12-19

---

### Challenge Description
> Perimeter monitoring on an isolated engineering segment flagged irregular diagnostic traffic leaving the environment, and a packet capture from the egress point has been supplied for investigation. Review the captured traffic to determine what activity occurred across the boundary and recover the containment token.

Supplied file: `capture.pcap` (from `echoes-of-exfiltration.zip`).

---

### Reconnaissance
The capture contains 11,088 packets — exclusively DNS (`UDP/53`) traffic (5,544 queries and 5,544 responses) between 50 internal hosts (`192.168.10.10`–`192.168.10.59`) and the internal resolver `192.168.10.2`.

Grouping queries by base domain immediately isolates a set of anomalous external domains queried solely by `192.168.10.45` (MAC `00:50:56:b8:41:a2`), all resolving to `198.51.100.53` (`TTL=300`):

- `telemetry.ns-edge-sync.com` (39 queries)
- `telemetry.ns-edge-synk.com` (3 queries)
- `telemetry.ns-edge-sync.org` (1 query)
- `telemetry.ns-edge-sync.net` (1 query)

Inspecting the subdomain labels reveals a structured DNS exfiltration protocol:

```text
<session_id>.syn.<seed_hex>.<crc8>.telemetry.ns-edge-sync.com
<session_id>.<seq_hex>.<base32_payload>.<crc8>.telemetry.ns-edge-sync.com
```

Specifically:
1. A handshake packet arrives first (packet `#1004`, `t=1762770240.000000`):
   `a7f2.syn.c4f9a12b.05.telemetry.ns-edge-sync.com`
2. 33 subsequent `a7f2` data queries carry 4-hex-digit sequence numbers `0000`–`001a` (27 unique chunks, sent out of order), lowercase unpadded RFC 4648 Base32 payloads (32 chars = 20 bytes for chunks `0000`–`0019`, 20 chars = 12 bytes for the final chunk `001a`, totaling 532 bytes), and a 2-hex-digit trailing tag.
3. 10 decoy queries use random `bXXX` session IDs (`b704`, `b754`, `b338`, `b674`, `b350`, `b195`, `b792`, `b242`, `b125`, `b132`) spanning `.com`, `.org`, `.net`, and typosquatted `ns-edge-synk.com`.

---

### Investigation
1. **Identifying the checksum algorithm:** Six `a7f2` chunks (`0002`, `0007`, `000c`, `0011`, `0015`, `0018`) appeared twice with identical Base32 payloads but different 1-byte tags. Comparing each pair showed `tag1 ^ tag2 == 0xa5` in all six cases, indicating simulated corrupted-checksum retransmissions. Sweeping CRC-8 parameters over the ASCII Base32 label matched **CRC-8/MAXIM** (polynomial `0x31`, reflected `0x8c`, init `0x00`, xorout `0x00`):
   - Data chunks: `crc8_maxim(payload.encode()) == tag`
   - Handshake (`syn`): `crc8_maxim(f"syn.{seed}".encode()) == 0x05`
2. **Filtering & reassembly:** Filtering to session `a7f2` on `telemetry.ns-edge-sync.com`, validating CRC-8/MAXIM to discard the six `^ 0xa5` corrupted duplicates, sorting sequence numbers `0000` through `001a`, and Base32-decoding yields 532 high-entropy bytes (7.62 bits/byte).
3. **Decrypting the exfiltrated stream:** Using the 4-byte hex seed `c4f9a12b` from the `syn` packet, each chunk `i` (`0..26`) is XOR-encrypted with a per-chunk SHA-256 keystream:

```python
keystream = hashlib.sha256(f"{seed}:{seq_i}".encode()).digest()
plaintext_chunk = bytes(b ^ keystream[j] for j, b in enumerate(chunk))
```

4. **Extracting the archive:** Joining all 27 decrypted chunks produces a valid 532-byte `.tar.gz` archive containing `confidential_report.txt` (526 bytes), which holds the recovery token:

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

---

### Pivots & Dead Ends
- **Tried:** checking for ICMP traffic first because of the title "Echoes of Exfiltration" and "diagnostic traffic" → **Result:** zero ICMP or TCP packets; all 11,088 packets are UDP/53 → **Pivot to:** DNS domain frequency and per-host anomaly analysis.
- **Tried:** investigating `192.168.10.45`'s elevated volume of normal queries (217 non-exfil queries vs ~110 for other hosts) and 15 `*.corp.internal.local` NXDOMAINs → **Result:** `192.168.10.45` simply had two MAC addresses in the capture (`00:50:56:b8:41:a2` for the exfil host and `00:50:56:b8:2d:a1` for background traffic), and the 8-character random subdomains were standard NXDOMAIN noise → **Pivot to:** focusing exclusively on the `a7f2` DNS channel.
- **Tried:** stream-wide decryption of the 532-byte blob using `c4f9a12b` with repeating 4-byte XOR, RC4, LCG/xorshift PRNGs, AES-CTR/CBC, and SHA-256 counter mode → **Result:** no valid headers or low-entropy output → **Pivot to:** per-chunk key derivation combining the seed and sequence index (`SHA-256(f"{seed}:{seq}")`), which immediately recovered the gzip magic bytes (`1f 8b 08`) and `.tar.gz` header.

---

### Solver Script (`echoes-of-exfiltration/solve.py`)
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

---

### Flag
`AJCCBC{dns_subd0m41n_c0v3rt_3xf1l-f346038e59d23622173734bc6312b5f9}`

---

### Tools Used
- Python 3 (standard library `struct`, `base64`, `hashlib`, `tarfile`): PCAP/DNS parsing, CRC-8/MAXIM validation, per-chunk SHA-256 stream decryption, and `.tar.gz` extraction

---

### Key Takeaways
- DNS tunneling often pairs out-of-order sequencing, integrity checks, and lookalike/decoy sessions to evade naive extraction; identifying the session handshake (`syn`) and validating per-chunk checksums cleanly separates signal from noise.
- High-entropy chunks after Base32 decoding do not rule out simple stream ciphers when the underlying payload is compressed (`.tar.gz`), and when global keystreams fail on chunked protocols, always test per-chunk key derivation (`H(seed:seq)`).
- **SOC / Detection Angle:** Even on an isolated engineering segment, allowing unrestricted recursive DNS resolution creates an egress covert channel. Detect this pattern by alerting on single-host queries to newly observed domains with high-entropy subdomains, fixed label structures, and unusual query-length distributions, and mitigate it on segmented OT/engineering networks via strict DNS allow-listing or split-horizon internal-only resolution.
