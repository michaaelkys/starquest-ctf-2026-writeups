#!/usr/bin/env python3
"""
Solver for ASEAN StarQuest CTF 2026 - Web Exploitation: Iron Monolith rock band.

This script documents the decode step once the liner-notes PDF text has been
extracted (e.g. via `pdftotext -layout liner.pdf liner.txt`). The FTP
enumeration / credential-guessing / authenticated download steps were done
interactively through a browser session (see the write-up) because the
automation sandbox's network couldn't reach the CTF target directly.

Usage:
    pdftotext -layout Parity_Breaker_Vinyl_Master_LinerNotes.pdf liner.txt
    python3 solve.py liner.txt
"""
import re
import sys


def decode(path: str) -> str:
    text = open(path, encoding="utf-8").read()

    # Each stem line looks like: "(41) 0. Cipher Chaos"
    pattern = re.compile(r"\((\w{2})\)\s+(\d{1,3})\.\s")
    stems = {int(idx): hexval for hexval, idx in pattern.findall(text)}

    def popcount_even(n: int) -> bool:
        return bin(n).count("1") % 2 == 0

    # "Evil numbers": non-negative integers with an even number of 1 bits
    # in their binary representation (OEIS A001969).
    evil_indices = [i for i in sorted(stems) if popcount_even(i)]

    flag = "".join(chr(int(stems[i], 16)) for i in evil_indices)
    return flag


if __name__ == "__main__":
    liner_txt = sys.argv[1] if len(sys.argv) > 1 else "liner.txt"
    print(decode(liner_txt))
