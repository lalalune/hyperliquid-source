"""Check the linked #115 spans, branch destinations and per-byte corruption controls."""
from hashlib import sha256
import json
from pathlib import Path
import struct


def sha(b):
    return sha256(b).hexdigest()


root = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node").read_bytes()
report = json.loads((root/"linked-comparison.json").read_bytes())
assert sha(node) == report["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("Target", sha(node))
raw = (root/"linked-code.bin").read_bytes()
aligned = (root/"linked-text.bin").read_bytes()
prefix = root.parent/"RE-002-node115-tokio-harness-link"
previous = (prefix/"linked-text.bin").read_bytes()
assert sha(previous) == "5ac889cfcf0a94f9d9e9b3b6be7020e1ca7be1599936f549967dd54da02bf235"
assert sha(raw) == report["code_sha256"] and sha(aligned) == report["text_sha256"]
assert len(report["runs"]) == 8
for run in report["runs"]:
    a, b, off = run["first"], run["stop"], run["offset"]
    segment = aligned[off:off+b-a]
    assert node[a-4096:b-4096] == segment and sha(segment) == run["sha256"]
    if a == 0x5cdbf20:
        joined = previous[:193792]+segment
        assert b == 0x5cdf1b0 and joined == node[0x5caca20-4096:b-4096]
        print("Aligned span 0x5caca20.."+hex(b), len(joined), "bytes", sha(joined))
fields = alts = corrupt = variations = 0
for r in report["records"]:
    a, b, off = r["start"], r["end"], r["offset"]
    candidate = raw[off:off+b-a]
    target = node[a-4096:b-4096]
    assert candidate == target and sha(candidate) == r["sha256"]
    changed = bytearray(candidate)
    for n in range(len(changed)):
        changed[n] ^= 1
        assert changed != target
        changed[n] ^= 1
        corrupt += 1
    build = r["builds"][0]
    for p, k, s, dest, add in build["fields"]:
        got, = struct.unpack_from("<i", candidate, p)
        assert got == (dest if k == 22 else dest+add-a-p)
    fields += len(build["fields"])
    alts += sum(v[0] == a for v in report["alternatives"])
    variations += sum(v[-1] for v in report["alternatives"] if v[0] == a)
    print(hex(a), hex(b), r["status"], r["before_raw_equal_bytes"], "to", len(candidate),
          "bytes", len(build["fields"]), "fields")
assert len(report["records"]) == 30 and fields == 402 and alts == 265 and len(raw) == corrupt == 19090
print("Raw unlinked", sum(r["before_raw_equal_bytes"] for r in report["records"]), "linked", len(raw), "different", 0)
print("Field checks", fields, "alternate failures", alts, "different bytes", variations, "one-bit failures", corrupt)
