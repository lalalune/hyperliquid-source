"""Direct callers of each Recent::insert instance and the Location each passes in rcx (static, offline).

Usage (from the repository root): callers.py ADDRESS...
"""
import struct
import sys

import numpy as np

D = open("artifacts/node/115/hl-node", "rb").read()
SHOFF = struct.unpack_from("<Q", D, 0x28)[0]
SECS = [struct.unpack_from("<IIQQQQ", D, SHOFF + i * 64) for i in range(struct.unpack_from("<H", D, 0x3c)[0])]
RELATIVE = {}
for s in SECS:
    if s[1] == 4:
        for i in range(0, s[5], 24):
            off, info, add = struct.unpack_from("<QQq", D, s[4] + i)
            if info & 0xffffffff == 8:
                RELATIVE[off] = add


def read(a, k):
    for s in SECS:
        if s[3] <= a < s[3] + s[5] and s[1] != 8:
            return D[s[4] + a - s[3]:][:k]


def main(targets):
    addr, off, size = next((s[3], s[4], s[5]) for s in SECS if s[2] & 4 and s[5] > 1 << 20)
    b = np.frombuffer(D, dtype=np.uint8, count=size, offset=off)
    idx = np.nonzero(b[:-5] == 0xe8)[0]
    rel = b[idx + 1].astype(np.int64) | b[idx + 2].astype(np.int64) << 8 | b[idx + 3].astype(np.int64) << 16 \
        | b[idx + 4].astype(np.int64) << 24
    dst = addr + idx + 5 + np.where(rel >= 1 << 31, rel - (1 << 32), rel)
    for t in targets:
        for i in idx[dst == t]:
            site = addr + int(i)
            win = read(site - 40, 40)
            j = win.rfind(b"\x48\x8d\x0d")
            loc = None
            if j >= 0:
                loc = site - 40 + j + 7 + struct.unpack("<i", win[j + 3:j + 7])[0]
            if loc is None:
                print("%#x called from %#x, no lea rcx in the 40 bytes before the call" % (t, site))
                continue
            _, n, line, col = struct.unpack("<QQII", read(loc, 24))
            path = read(RELATIVE[loc], n).decode()
            print("%#x called from %#x, rcx = Location %#x = %s:%d:%d" % (t, site, loc, path, line, col))


if __name__ == "__main__":
    main([int(a, 16) for a in sys.argv[1:]])
