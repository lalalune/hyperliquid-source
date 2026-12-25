"""Compare retained Rust output and independently resolve the suspended-read edges."""
import hashlib
import json
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
import verify as v

packet = here.parents[1] / "RE-012-i3911-exchange-future-drops"
image = v.X.load_image()
record = json.loads((packet / "records.json").read_text())["records"][0]
start, end = image.exact_fde(0x5a41000)
assert [start, end] == [record["start"], record["end"]]
src = (packet / "rebuilt.bin").read_bytes()[:end-start]
dst = image.blob[image.offset(start):image.offset(end)]
for label, body in (("source", src), ("target", dst)):
    digest = hashlib.sha256(body).hexdigest()
    assert digest == record[label + "_body_sha256"]
    print(label, digest)
fields = {r["offset"]: r["kind"] for r in record["relocations"]}
assert len(fields) == 14
mask = {j for i in fields for j in range(i, i+4)}
assert len(mask) == 56
assert all(a == b for i, (a, b) in enumerate(zip(src, dst)) if i not in mask)
print("raw", sum(a == b for a, b in zip(src, dst)), len(dst), "fixed", len(dst)-len(mask))
print("four-byte fields", sorted(fields))
rel = image.relative()

def resolve(body, offset):
    kind = fields[offset]
    disp = int.from_bytes(body[offset:offset+4], "little", signed=True)
    dest = start + offset + 4 + disp
    if kind == 9:
        assert body[offset-2:offset] == b"\xff\x15"
        return dest, rel.get(dest)
    assert kind == 4 and body[offset-1] in (0xe8, 0xe9)
    return dest, dest

for offset, expected in [(83, 0x5a47120), (223, 0x5a462f0), (250, 0x635de30),
                         (286, 0x635de30), (305, 0x5a50650)]:
    address, target = resolve(dst, offset)
    assert target == expected
    if fields[offset] == 9:
        assert address == 0x64df4a0
    corrupt = bytearray(dst)
    corrupt[offset] ^= 1
    assert resolve(corrupt, offset)[1] != expected
    print(hex(start+offset), src[offset:offset+4].hex(), dst[offset:offset+4].hex(),
          hex(address), hex(target), "displacement control rejected")
