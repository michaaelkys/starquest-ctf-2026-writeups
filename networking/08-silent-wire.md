[← All write-ups](../README.md)

# 08. Silent Wire (Networking)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Networking | **Difficulty:** Hard | **Points:** 300 | **Date solved:** 2026-12-19

---

### Challenge Description
> Data-loss monitoring triggered an alert for unauthorized outbound data movement alongside host session telemetry, and both the packet capture and session context have been turned over to the SOC. Correlate the packet capture and session context to determine how the transfer occurred and recover the containment token.

Files: `traffic.pcapng`, `sslkeys.log` (NSS key log extracted from the victim's process memory).

---

### Reconnaissance
`sslkeys.log` holds TLS 1.3 traffic secrets for 8 sessions, so the capture is decryptable. Protocol hierarchy showed 1,910 TCP frames, 8 DNS frames and no plaintext HTTP, so everything interesting is inside TLS.

```text
tshark -r traffic.pcapng -qz conv,tcp
10.100.4.152 <-> 104.16.124.96:443   cloudflare browsing
10.100.4.152 <-> 185.125.190.83:443  security.ubuntu.com updates
10.100.4.152 <-> 20.190.148.165:443  login.microsoftonline.com
10.100.4.152 <-> 198.51.100.45:443   telemetry.crowdsentinel-cloud.com   <-- odd
```

Everything but the last is normal background. `198.51.100.45` is a TEST-NET address posing as an EDR vendor.

---

### Investigation
1. Decrypted with the key log:
   `tshark -r traffic.pcapng -o tls.keylog_file:sslkeys.log -Y 'tcp.stream==5 && http2' -T fields -e http2.streamid -e http2.header.value -e http2.data.data`
   Stream 5 is HTTP/2 with `content-type: application/grpc`, calling `CrowdSentinel.TelemetryService/SyncTelemetryStream`.
2. Parsed the gRPC frames (5-byte header + protobuf). The server pushed a message containing the command `cat /var/lib/secret/flag.txt`, so this is a C2 channel disguised as EDR telemetry.
3. The host replied with 4 protobuf messages (field 4 = 45-byte chunk, trailing CRC32). The first chunk starts with `78 da`, the zlib header.
4. Concatenated the chunks in order and ran `zlib.decompress`:

```text
[+] HOST: sec-ops-wk04.corp.internal.local
[+] CMD: cat /var/lib/secret/flag.txt
[+] STATUS: 0 (SUCCESS)
[+] PAYLOAD:
AJCCBC{...}
```

---

### Pivots & Dead Ends
- **Tried:** zlib on the raw concatenated protobuf messages → **Result:** "incorrect header check" → **Why it failed:** I included protobuf framing and the CRC bytes, not just field 4 → **Pivot to:** extract only field 4 per message, then decompress.

---

### Solver Script
```python
import zlib
# s7.txt = tshark http2.data.data output for the gRPC stream (hex, comma separated)
raw = []
for line in open("s7.txt"):
    for h in line.strip().split(","):
        if not h: continue
        d = bytes.fromhex(h); p = 0
        while p + 5 <= len(d):
            ln = int.from_bytes(d[p+1:p+5], "big")
            raw.append(d[p+5:p+5+ln]); p += 5 + ln
# messages 2..5 are the chunks; byte 7 = chunk length, data starts at byte 8
chunks = b"".join(m[8:8+m[7]] for m in raw[2:6])
print(zlib.decompressobj().decompress(chunks).decode())
```

---

### Flag
`AJCCBC{grpc_pr0t0buf_http2_d1ss3ct-6d88331d45745e55d439f183cf09bcf7}`

---

### Tools Used
- tshark: TLS decryption with the key log, HTTP/2 field extraction
- Python (zlib): reassembling and decompressing the chunks

---

### Key Takeaways
- Key log + pcap means decrypt first, then look for the one flow that does not match the rest of the traffic.
- gRPC is length-prefixed protobuf over HTTP/2. Raw field bytes starting `78 da` are zlib.
- **SOC / Detection Angle:** Look for gRPC to non-standard hosts or IPs that do not match the vendor's real infrastructure, bidirectional streams where the "server" sends shell commands, and TLS 1.3 session keys dumped from process memory (credential or memory access alerts on the endpoint).
