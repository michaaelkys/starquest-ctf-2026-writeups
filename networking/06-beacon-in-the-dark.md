[← All write-ups](../README.md)

# 06. Beacon in the Dark (Networking)

Event: ASEAN StarQuest CTF 2026 | Category: Networking | Difficulty: Easy | Points: 100 | Date solved: 2026-12-19

## Opening the Capture

We get a single capture file, `sensor_stream.pcapng` (from `beacon-in-the-dark.zip`), taken after an industrial controller started sending unexpected traffic to a workstation.

There are 2,986 packets in total. Almost all of them are boring background noise: HTTP polling between `10.42.1.15` and `10.42.1.10`, plus ARP, mDNS, SSDP, DHCP Inform, and NTP. The one weird conversation is 186 UDP packets on port `9200` from `10.42.1.88` (chiller controller `RTU-BLDG4-CHILLER-01`) to `10.42.1.15`.

## Figuring Out the Custom Protocol

Every UDP/9200 payload starts with the ASCII letters `BMSP`, which isn't a standard protocol. Lining up a few packets made the 10-byte header pretty easy to read:

```text
BMSP 13 37 00 <seq> <type> <len> <payload...>
```

So it starts with `BMSP`, then `13 37`, a zero byte, a 1-byte sequence number, a 1-byte packet type, a 1-byte payload length, and then the actual payload bytes.

Packet types `1` and `2` held short binary sensor data. Type `3` packets carried 20-byte pieces of plain ASCII text with sequence numbers running from `100` to `152`.

Five packets showed up with a broken header (`BMS\x00`) and the payload `CORRUPTED_STREAM_DATA`, so I filtered those out. Because UDP packets arrived out of order and a few were duplicated, I dumped every valid type `3` chunk into a Python dictionary keyed by its sequence number (which automatically drops duplicates) and sorted by key.

## Putting the Message Back Together

Every sequence number from `100` to `152` was there, and joining them printed out a "BMS Controller Emergency Runbook".

I briefly stopped at the "Security Compliance Token Hash" field (`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`) wondering if I needed to crack it, until I recognized that hash: it's the SHA-256 of an empty string. Classic decoy. Right above it sat the "Emergency Controller Override Token", which was the actual flag.

## The Script ([`beacon-in-the-dark/solve.py`](beacon-in-the-dark/solve.py))

```python
from scapy.all import rdpcap, UDP, IP

p = rdpcap("sensor_stream.pcapng")
chunks = {}
for x in p:
    if UDP in x and 9200 in (x[UDP].sport, x[UDP].dport):
        d = bytes(x[UDP].payload)
        if d[:4] == b'BMSP' and d[8] == 3:        # type 3 = text chunk
            chunks[d[7]] = d[10:10 + d[9]]        # key by sequence number

print(b''.join(chunks[k] for k in sorted(chunks)).decode())
```

## Flag

`AJCCBC{un3ncrypt3d_s3ns0r_chunk_str34m-69513bd5ab12f45abee69696c162b6e9}`

## Takeaway

When a PCAP has weird UDP traffic on a random port, inspect a few payloads side by side to spot repeating headers, sequence bytes, and packet types. Keying chunks by sequence number handles out-of-order packets and duplicates in one shot.
