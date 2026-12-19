[← All write-ups](../README.md)

# 06. Beacon in the Dark (Networking)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Networking | **Difficulty:** Easy | **Points:** 100 | **Date solved:** 2026-12-19

---

### Challenge Description
> Industrial network sensors generated a baseline anomaly alert when an operational controller initiated unexpected traffic toward a workstation, and the corresponding packet capture has been provided to responders. Analyze the captured network traffic to determine the nature of the communication and recover the containment token.

Supplied file: `sensor_stream.pcapng` (from `beacon-in-the-dark.zip`).

---

### Reconnaissance
The capture has 2,986 packets. Most of them are normal background traffic: HTTP polling between 10.42.1.15 and 10.42.1.10, ARP, mDNS, SSDP, DHCP Inform and NTP. The odd one out was UDP port 9200, sent from 10.42.1.88 (the chiller controller, asset `RTU-BLDG4-CHILLER-01`) to 10.42.1.15. There were 186 packets, and each payload began with the bytes `BMSP`, which is not a known protocol.

```text
BMSP 13 37 00 <seq> <type> <len> <payload...>
```

Type 1 and type 2 packets are short binary telemetry. Type 3 packets carry ASCII text, 20 bytes at a time, and the sequence byte runs from 100 to 152.

---

### Investigation
1. I parsed every UDP/9200 packet with scapy and read the header as: magic `BMSP`, `13 37`, a byte that is always 0, the sequence number, the type, the length, then the payload.
2. Five packets had a corrupted magic (`BMS\x00`) and the payload `CORRUPTED_STREAM_DATA`. I treated these as decoys and dropped them.
3. The type 3 chunks arrive out of order and some are duplicated. I keyed them by sequence number, which removes the duplicates, and sorted them. All sequence numbers 100 to 152 were present.
4. Joined together, they form a "BMS Controller Emergency Runbook". The "Emergency Controller Override Token" in it is the flag.

```python
chunks = {}
for pkt in packets_udp_9200:
    d = bytes(pkt[UDP].payload)
    if d[:4] == b'BMSP' and d[8] == 3:        # type 3 = text chunk
        chunks[d[7]] = d[10:10 + d[9]]         # key by sequence number
print(b''.join(chunks[k] for k in sorted(chunks)).decode())
```

---

### Pivots & Dead Ends
- **Tried:** reading the runbook's "Security Compliance Token Hash" as a clue → **Result:** `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` → **Why it failed:** that is the SHA-256 of an empty string, so it is a decoy, not a token → **Pivot to:** the override token above it.

---

### Solver Script (`beacon-in-the-dark/solve.py`)
```python
from scapy.all import rdpcap, UDP, IP
p = rdpcap("sensor_stream.pcapng")
chunks = {}
for x in p:
    if UDP in x and 9200 in (x[UDP].sport, x[UDP].dport):
        d = bytes(x[UDP].payload)
        if d[:4] == b'BMSP' and d[8] == 3:
            chunks[d[7]] = d[10:10 + d[9]]
print(b''.join(chunks[k] for k in sorted(chunks)).decode())
```

---

### Flag
`AJCCBC{un3ncrypt3d_s3ns0r_chunk_str34m-69513bd5ab12f45abee69696c162b6e9}`

---

### Tools Used
- Python 3 with scapy: parsing the custom UDP protocol and rebuilding the stream

---

### Key Takeaways
- Unknown traffic on an odd port usually means a custom protocol. Work out the header layout, then check which fields look like sequence numbers and types.
- UDP does not guarantee order, so the protocol carried its own sequence byte. Sort by it and drop duplicates.
- Expect decoys: corrupted-magic packets and a fake "hash" that was just the SHA-256 of nothing.
- **SOC / Detection Angle:** the "emergency token" crossed the field network in cleartext on UDP/9200. Anyone who can capture that segment can read it. Detect it with an IDS rule that alerts on non-standard UDP traffic between controllers and workstations, and fix it by encrypting or authenticating the field bus.
