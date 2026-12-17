"""Check node #115's partial record writer at the period initializer."""
import hashlib
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
from abci_greeting_115 import eh_frame_records, mapping, parse_lsda, sections


def require(ok, message):
    if not ok:
        raise ValueError(message)


image = Path("artifacts/node/115/hl-node").read_bytes()
identity = hashlib.sha256(image).hexdigest()
require(identity == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "wrong node")
print("Linux x86-64 #115", identity)
secs = sections(image)
frames = {f["start"]: f for f in eh_frame_records(image, secs)[1]}
ctor = frames[0x14c3b30]
require((ctor["end"], ctor["lsda"]) == (0x14c3c86, 0x172c40), "constructor FDE")
require(frames[0x14c48d0]["end"] == 0x14c4955, "buffer cleanup FDE")
paths = parse_lsda(image, secs, ctor)
edge, = [r for r in paths if r["start"] <= 0x14c3c1b < r["end"]]
require((edge["start"], edge["end"], edge["landing"], edge["action"]) ==
        (0x14c3bff, 0x14c3c21, 0x14c3c26, 0), "period unwind")
print("LSDA", hex(ctor["lsda"]), "regions", len(paths), "period call lands at", hex(edge["landing"]))

rela, = [s for s in secs if s["name"] == ".rela.dyn"]
start = rela["offset"]
slots = {k: v for k, t, v in struct.iter_unpack("<QQq", image[start:start + rela["size"]]) if t == 8}
require(slots[0x64efce0] == 0x14c4770, "period initializer")
for site, slot, dest in [(0x14c3b51, 0x64e0028, 0x15020f0), (0x14c3b6d, 0x64e0030, 0x64efce0),
                         (0x14c3c1b, 0x64df9f0, 0x5c87d50), (0x14c3c36, 0x64df4a0, 0x635de30)]:
    width = 7 if site == 0x14c3b6d else 6
    _, off = mapping(secs, site, width)
    disp, = struct.unpack_from("<i", image, off + width - 4)
    require(site + width + disp == slot and slots[slot] == dest, "wrong binding")
    print(hex(site), hex(slot), "->", hex(dest))

# Directory call, empty sentinel, Once, path and buffer drops, early return, resume.
for va, expected in [
    (0x14c3b51, "ff15d1c40105"),
    (0x14c3b5c, "48b80000000000000080488904244d8b364c8b2dbcc40105418b450885c07574"),
    (0x14c3c1b, "ff15cfbd0105e956ffffff"),
    (0x14c3c26, "4989c74d85f6740e4889df4c89f631d2ff1564b801054889e7e88c0c0000eb1f"),
    (0x14c48d4, "488b374889f048f7d871084883c4085b415ec3"),
    (0x14c3c65, "4c89ffe8e3cdf204"),
]:
    n = len(expected) // 2
    _, off = mapping(secs, va, n)
    raw = image[off:off + n].hex()
    require(raw == expected and image[off+1:off+1+n].hex() != expected, hex(va))
    print(hex(va), raw)
print("PASS six sequences, six one-byte shifts rejected")
