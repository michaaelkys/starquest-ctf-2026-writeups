[← All write-ups](../README.md)

# 08. Silent Wire (Networking)

Event: ASEAN StarQuest CTF 2026 | Category: Networking | Difficulty: Hard | Points: 300 | Date solved: 2026-12-19

## First Look

This one comes with two files: `traffic.pcapng` and `sslkeys.log` (an NSS key log pulled from the victim's process memory containing TLS 1.3 traffic secrets for 8 sessions).

A quick check of the capture showed 1,910 TCP frames, 8 DNS frames, and zero plaintext HTTP, so everything worth reading was inside TLS. Listing the TCP conversations with `tshark` narrowed it down fast:

```text
tshark -r traffic.pcapng -qz conv,tcp
10.100.4.152 <-> 104.16.124.96:443   cloudflare browsing
10.100.4.152 <-> 185.125.190.83:443  security.ubuntu.com updates
10.100.4.152 <-> 20.190.148.165:443  login.microsoftonline.com
10.100.4.152 <-> 198.51.100.45:443   telemetry.crowdsentinel-cloud.com   <-- odd
```

The first three are normal traffic, while `198.51.100.45` is a TEST-NET IP pretending to be an EDR vendor (`telemetry.crowdsentinel-cloud.com`).

## Decrypting the gRPC Stream

I fed `sslkeys.log` to `tshark` and dumped stream 5:

```text
tshark -r traffic.pcapng -o tls.keylog_file:sslkeys.log -Y 'tcp.stream==5 && http2' -T fields -e http2.streamid -e http2.header.value -e http2.data.data
```

Stream 5 turned out to be HTTP/2 carrying gRPC (`content-type: application/grpc`) to `CrowdSentinel.TelemetryService/SyncTelemetryStream`.

gRPC wraps each protobuf message in a 5-byte frame header (1 byte compression flag plus a 4-byte big-endian length). Unpacking the frames showed the server sending down `cat /var/lib/secret/flag.txt`, so the "EDR telemetry" was really a C2 channel.

The host answered with four protobuf messages, each packing a 45-byte chunk into field 4 followed by a CRC32. The first chunk started with `78 da`, which is a zlib compression header.

My first decompression attempt threw `"incorrect header check"` because I concatenated the entire raw protobuf messages (including framing bytes and trailing CRC32s) instead of pulling out only field 4. Once I sliced out just the chunk bytes (byte 7 holds the length and data starts at byte 8) for messages 2 through 5 and ran `zlib`, out came the command output with the flag:

```text
[+] HOST: sec-ops-wk04.corp.internal.local
[+] CMD: cat /var/lib/secret/flag.txt
[+] STATUS: 0 (SUCCESS)
[+] PAYLOAD:
AJCCBC{...}
```

## The Script

```python
import zlib

# s7.txt = tshark http2.data.data output for the gRPC stream (hex, comma separated)
raw = []
for line in open("s7.txt"):
    for h in line.strip().split(","):
        if not h:
            continue
        d = bytes.fromhex(h)
        p = 0
        while p + 5 <= len(d):
            ln = int.from_bytes(d[p+1:p+5], "big")
            raw.append(d[p+5:p+5+ln])
            p += 5 + ln

# messages 2..5 hold the chunks; byte 7 = chunk length, data starts at byte 8
chunks = b"".join(m[8:8+m[7]] for m in raw[2:6])
print(zlib.decompressobj().decompress(chunks).decode())
```

## Flag

`AJCCBC{grpc_pr0t0buf_http2_d1ss3ct-6d88331d45745e55d439f183cf09bcf7}`

## Takeaway

When a challenge hands you a PCAP and an `sslkeys.log`, decrypt first and spot the one destination that looks out of place. For gRPC traffic, remember to strip both the 5-byte gRPC length prefix and the protobuf field wrapper before feeding `78 da` chunks into zlib.
