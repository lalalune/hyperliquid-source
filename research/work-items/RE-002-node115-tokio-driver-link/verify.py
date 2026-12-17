"""Verify unmasked #115 functions, rejected placements and prior contiguous coverage."""
from hashlib import sha256
import json
from pathlib import Path
import struct


def sha(b):
    return sha256(b).hexdigest()


root = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node").read_bytes()
proof = json.loads((root/"linked-comparison.json").read_bytes())
assert sha(node) == proof["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("Target", sha(node))
raw = (root/"linked-code.bin").read_bytes()
aligned = (root/"linked-text.bin").read_bytes()
assert sha(raw) == proof["code_sha256"] and sha(aligned) == proof["text_sha256"]
span = proof["run"]
assert (span["first"], span["stop"], span["methods"], span["padding"]) == (0x5cdf1b0, 0x5ce0b30, 31, 194)
assert aligned == node[span["first"]-4096:span["stop"]-4096]
prefix = (root.parent/"RE-002-node115-tokio-harness-link/linked-text.bin").read_bytes()
assert sha(prefix) == "5ac889cfcf0a94f9d9e9b3b6be7020e1ca7be1599936f549967dd54da02bf235"
previous = root.parent/"RE-002-node115-signal-registration-link"
log = (previous/"linked-comparison.json").read_bytes()
assert sha(log) == proof["signal_registration"]
old = json.loads(log)
middle = (previous/"linked-text.bin").read_bytes()
assert sha(middle) == old["text_sha256"]
run, = [r for r in old["runs"] if r["first"] == 0x5cdbf20 and r["stop"] == span["first"]]
joined = prefix[:193792]+middle[run["offset"]:run["offset"]+run["bytes"]]+aligned
assert joined == node[0x5caca20-4096:span["stop"]-4096]
print("Aligned span 0x5caca20.."+hex(span["stop"]), len(joined), "bytes", sha(joined))
for u, start, va, digest, rel in proof["jump_tables"]:
    table = node[va:va+504]
    assert sha(table) == digest
    offsets = [v+va-start for v, in struct.iter_unpack("<i", table)]
    assert len(offsets) == 126 and min(offsets) >= 0 and max(offsets) < 192
    assert sha(struct.pack("<126i", *offsets)) == rel
    print(hex(start), u, "jump table", hex(va), len(offsets), digest)
fields = shifts = alts = variations = corrupted = last = pos = 0
for r in proof["records"]:
    a, b = r["start"], r["end"]
    assert a >= last and b > a and b-a == r["length"] and r["offset"] == pos
    last = b
    candidate = raw[pos:pos+b-a]
    target = node[a-4096:b-4096]
    assert candidate == target and sha(candidate) == r["sha256"]
    pos += len(candidate)
    changed = bytearray(candidate)
    for i in range(len(changed)):
        changed[i] ^= 1
        assert changed != target
        changed[i] ^= 1
        corrupted += 1
    build, = r["builds"]
    links = build["fields"]
    assert len(links) == len(build["controls"])
    for (p, k, _, dest, add), (off, digest, diff) in zip(links, build["controls"]):
        assert p == off and k in (2, 4, 9, 22)
        value = dest if k == 22 else dest+add-a-p
        assert struct.unpack_from("<i", candidate, p)[0] == value
        wrong = bytearray(candidate)
        struct.pack_into("<i", wrong, p, value+8)
        assert wrong != target and sha(wrong) == digest and sum(x != y for x, y in zip(wrong, target)) == diff
        fields += 1
        shifts += diff
    for caller, u, i, dest, alt, digest, diff in proof["alternatives"]:
        if caller != a:
            continue
        wrong = bytearray(candidate)
        for p, k, _, value, add in links:
            if value == dest:
                struct.pack_into("<i", wrong, p, alt if k == 22 else alt+add-a-p)
        assert wrong != target and sha(wrong) == digest and sum(x != y for x, y in zip(wrong, target)) == diff
        alts += 1
        variations += diff
    print(hex(a), hex(b), r["status"], r["before_raw_equal_bytes"], "to", len(candidate), "bytes", len(links), "fields")
assert len(proof["records"]) == 58 and pos == len(raw) == corrupted == 12649
assert (fields, shifts, alts, variations) == (376, 386, 511, 1469)
for status in ("new", "upgrade"):
    records = [r for r in proof["records"] if r["status"] == status]
    print(status, len(records), "FDEs", sum(r["length"] for r in records), "bytes")
print("Raw unlinked", sum(r["before_raw_equal_bytes"] for r in proof["records"]), "linked", len(raw), "different", 0)
print("Field failures", fields, "different bytes", shifts, "alternate failures", alts, "different bytes", variations)
print("Single-bit failures", corrupted)

