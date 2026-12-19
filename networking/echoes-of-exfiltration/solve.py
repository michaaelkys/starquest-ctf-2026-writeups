# Recover the DNS-exfiltrated tar.gz archive from capture.pcap.
# Usage: python3 solve.py capture.pcap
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

    # Parse PCAP (little-endian global header: 24 bytes, per-packet header: 16 bytes)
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
        if (flags >> 15) & 1:  # skip DNS responses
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
            if crc8_maxim(payload.encode()) == tag:  # drop bad-CRC duplicates (^ 0xa5)
                chunks[int(seq, 16)] = b32decode_unpadded(payload)

    assert seed is not None, "SYN handshake packet not found"

    # Decrypt each chunk i with SHA-256(f"{seed}:{i}") and reassemble the tar.gz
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
