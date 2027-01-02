"""Static facts behind the README: callers of 0x4f360f0, their panic Location paths, prefix uniqueness, qtys owners."""
import bisect
import collections
import glob
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import fde_extents  # noqa: E402

data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
TEXT_DELTA = 0x1000  # .text file offset = VA - 0x1000
START, SIZE = 0x4f360f0, 571
fdes = sorted((r["start"], r["end"]) for r in fde_extents.eh_frame_records(data)[1])
starts = [a for a, _ in fdes]


def owner(va):
    a, b = fdes[bisect.bisect_right(starts, va) - 1]
    return a, b - a


text = data[0x1000:0x63f0000]
callers = []
for m in re.finditer(rb"[\xe8\xe9]", text):
    i = m.start()
    if i + 5 <= len(text):
        va = i + 0x1000 + TEXT_DELTA
        if va + 5 + struct.unpack_from("<i", text, i + 1)[0] == START:
            callers.append(va)
for c in callers:
    a, n = owner(c)
    body = text[a - 0x2000:a - 0x2000 + n]
    sub = [hex(a + k) for k in range(n - 4) if body[k] == 0xe8
           and a + k + 5 + struct.unpack_from("<i", body, k + 1)[0] == 0x564c830]
    print("direct call at %s in FDE %s (%d bytes); its calls to 0x564c830: %s" % (hex(c), hex(a), n, ", ".join(sub)))

relative = dict()
phoff, = struct.unpack_from("<Q", data, 0x20)
count, = struct.unpack_from("<H", data, 0x38)
loads = []
for i in range(count):
    kind, _, off, vaddr, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + 56 * i)
    if kind == 1:
        loads.append((vaddr, off, filesz))


def read(va, n):
    for vaddr, off, filesz in loads:
        if vaddr <= va < vaddr + filesz:
            return data[off + va - vaddr:off + va - vaddr + n]
    return b""


shoff, = struct.unpack_from("<Q", data, 0x28)
shnum, = struct.unpack_from("<H", data, 0x3c)
for i in range(shnum):
    _, kind, _, _, off, size, _, _, _, ent = struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i)
    if kind == 4:
        for k in range(0, size, 24):
            where, info, addend = struct.unpack_from("<QQq", data, off + k)
            if info & 0xffffffff == 8:
                relative[where] = addend
for loc in (0x64aa398, 0x6487478):
    length, line, col = struct.unpack_from("<QII", read(loc, 24), 8)
    print("Location %s: %s line %d column %d" % (hex(loc), read(relative[loc], length).decode(), line, col))

prefix = data[START - TEXT_DELTA:START - TEXT_DELTA + 40]
print("first 40 bytes of the body occur %d time(s) in the file" % len(list(re.finditer(re.escape(prefix), data))))

owners = collections.Counter()
for f in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))):
    doc = json.loads(Path(f).read_text())
    for w in doc["windows"] if isinstance(doc, dict) else doc:
        if "qtys" in w["label"]:
            owners[(w.get("component"), w.get("dependency"))] += 1
print("registry windows whose label cites qtys:", sorted(owners.items(), key=str))
