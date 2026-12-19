# Rebuild the text stream hidden in the custom BMSP protocol (UDP/9200).
# Usage: python3 solve.py sensor_stream.pcapng
import sys
from scapy.all import rdpcap, UDP

chunks = {}
for pkt in rdpcap(sys.argv[1]):
    if UDP in pkt and 9200 in (pkt[UDP].sport, pkt[UDP].dport):
        d = bytes(pkt[UDP].payload)
        # header: magic(4) 13 37 00 seq(1) type(1) len(1) payload
        if d[:4] == b'BMSP' and d[8] == 3:          # type 3 = text chunk; bad magic = decoy
            chunks[d[7]] = d[10:10 + d[9]]          # key by seq -> drops duplicates
print(b''.join(chunks[k] for k in sorted(chunks)).decode())
