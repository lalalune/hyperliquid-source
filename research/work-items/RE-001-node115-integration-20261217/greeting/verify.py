"""Check the exact #115 TCP negative from the two compiler and target byte strings."""
import hashlib
import json
from pathlib import Path
import sys

if not __debug__:
    raise SystemExit("verification requires asserts")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare

p = HERE.parents[1] / "RE-012-node115-transport-greeting-decode"
r = json.loads((p / "records.json").read_bytes())
s = bytes.fromhex((p / "rebuilt.hex").read_text())
image = load_image()
start, end = image.exact_fde(0x2ce1590)
off = image.offset(start)
t = bytes(image.blob[off:off + end - start])
assert SHA256 == r["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert (start, end) == (r["start"], r["end"]) == (0x2ce1590, 0x2ce172e)
assert len(s) == len(t) == 414
print("node115", SHA256, hex(start), hex(end))
for name, body in (("source", s), ("target", t)):
    digest = hashlib.sha256(body).hexdigest()
    assert digest == r[name + "_body_sha256"]
    print(name, digest)
rels = r["object"]["relocations"]
assert [(v["offset"], v["kind"], v["addend"]) for v in rels] == [
    (offset, 4 if offset < 240 else 2, -4) for offset in (96, 211, 243, 252, 352, 364)
]
covered = {v["offset"] + j for v in rels for j in range(4)}
for v in rels:
    i = v["offset"]
    dest = start + i + 4 + int.from_bytes(t[i:i+4], "little", signed=True)
    assert dest == v["destination"]
    print("field", i, hex(dest))
raw = {i for i in range(len(t)) if t[i] != s[i]}
other = raw - covered
assert len(raw) == 58 and len(covered) == 24 and len(other) == 34
actual = compare(s, t, rels)
assert actual == r["comparison"] and not actual["relocation_qualified"]
assert sorted(other) == actual["non_relocation_difference_offsets"]
print("unmasked", *sorted(other))
for i in range(len(t)):
    changed = bytearray(s)
    changed[i] ^= 1
    cmp = compare(changed, t, rels)
    assert not cmp["raw_equal"] and not cmp["relocation_qualified"]
    assert cmp["non_relocation_difference_offsets"] == sorted(
        ((other - {i}) | ({i} if changed[i] != t[i] else set())) - covered
    )
print("414 single-bit source changes, no false full match")
