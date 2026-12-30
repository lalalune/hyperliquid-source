"""Check static #115 branches, both ordered stores, and full compiler extents."""
from pathlib import Path
import hashlib
import json
import random
import re
import struct
import subprocess
import sys

def sha(data):
    return hashlib.sha256(data).hexdigest()

def run(*args):
    return subprocess.check_output(args, text=True)

elf, out = map(Path, sys.argv[1:])
image = elf.read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(image) == digest
frames = run("readelf", "-wf", elf)
for a, b in [(0x3be6f50, 0x3be71fc), (0x35c1a40, 0x35c1c18)]:
    assert f"pc={a:016x}..{b:016x}" in frames
pins = {
    0x3be6f5e:"4881ea30f8ffff7215", 0x3be6f78:"480f43d1", 0x3be6f7c:"488d8e38ffffff",
    0x3be6f86:"480f47c8", 0x3be6f8d:"480f42c8", 0x3be6fb5:"e886aa9dff",
    0x3be7017:"483908", 0x3be7084:"4b390c32", 0x3be70a1:"4883deff",
    0x3be713d:"4883c0b0", 0x3be7141:"488d5008", 0x3be716b:"488d14d2",
    0x3be71a4:"4a390c30", 0x3be71c1:"4883deff", 0x3be71f0:"31c0",
    0x35c1a75:"4a3b4cde08", 0x35c1ab3:"bf03000000", 0x35c1ac5:"4a8b8cc680030000",
    0x35c1b49:"4e3b5cf908", 0x35c1b6f:"bf03000000"
}
def validate(text):
    for va, value in pins.items():
        offset = va - 0x35c1a40
        if text[offset:offset+len(value)//2].hex() != value:
            raise ValueError(hex(va))

text = bytearray(image[0x35c0a40:0x3be61fc])
validate(text)
for va in pins:
    index = va - 0x35c1a40
    text[index] ^= 1
    try:
        validate(text)
    except ValueError as error:
        assert str(error) == hex(va)
    else:
        raise AssertionError(va)
    text[index] ^= 1
jt = 0x797cec
assert [jt+d for d in struct.unpack_from("<4i", image, jt)] == [
    0x35c1b20, 0x35c1b80, 0x35c1bd4, 0x35c1bf0]
# Unsigned register operations through the two conditional moves, then
# a linear oracle independent of VecDeque::partition_point and BTreeMap.
mask = 2**64 - 1
neg = int.from_bytes(bytes.fromhex(pins[0x3be6f5e])[3:7], "little", signed=True) & mask
lag = int.from_bytes(bytes.fromhex(pins[0x3be6f7c])[3:], "little", signed=True)
rng = random.Random(3928)
lines, expected = [], []
for i in range(8192):
    a = rng.choice([0, 1, mask, mask-1, mask-1999, mask-2000, mask-2001,
                    mask-500, 2**63, rng.getrandbits(64)])
    q = rng.choice([0, mask, mask-1, rng.getrandbits(64), (a+1999)&mask,
                    (a+2000)&mask, (a+2001)&mask])
    dx = (a-neg)&mask if a < neg else mask
    cx = (q+lag)&mask
    if a > cx:
        cx = a
    if q < dx:
        cx = a
    keys = sorted({rng.getrandbits(64) for _ in range(rng.choice([0,1,4,12,128]))}
                  | {(cx+j)&mask for j in [-1,0,1] if rng.randrange(2)})
    lines.append(" ".join(map(str, [a,q,rng.randrange(len(keys)+1),*keys])))
    answer = "- -"
    for index, key in enumerate(keys):
        if key <= cx:
            answer = f"{key} {index}"
    expected.append(f"{answer} {answer}")
got = subprocess.check_output([out/"driver"], input="\n".join(lines)+"\n", text=True)
assert len(got.splitlines()) == len(expected)
wrapped = 0
for i, row in enumerate(got.splitlines()):
    split, result = row.split(" ", 1)
    assert result == expected[i], (lines[i], result, expected[i])
    wrapped += int(split) > 0
assert wrapped > 1000
target = image[0x3be5f50:0x3be61fc]
records = []
for label in ("shared", "repeat", "inline"):
    obj = out/(label+".o")
    size = int(re.search(r'^0+ ([0-9a-f]+) T lookup$', run('nm','-S',obj), re.M)[1],16)
    data = subprocess.check_output(["objcopy", "-O", "binary", "-j", ".text.lookup", obj, "/dev/stdout"])
    assert size == len(data) != len(target)
    (out/(label+".hex")).write_text(data.hex()+"\n", encoding="utf-8")
    records.append(dict(label="lookup", file=label+".hex", offset=0, size=size,
                        source_sha256=sha(data), dependency=None, address="0x3be6f50",
                        target_size=len(target), target_body_sha256=sha(target), artifact_sha256=digest,
                        raw_equal=data==target, comparison_mode="extent-mismatch"))
assert records[0]["source_sha256"] == records[1]["source_sha256"]
report = dict(bodies=records, lookups=2*len(lines), wrapped=wrapped, pin_controls=len(pins),
              output_sha256=sha(got.encode()))
(out/"comparison.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
print(report)
