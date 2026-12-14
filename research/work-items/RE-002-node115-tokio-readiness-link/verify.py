"""Verify unmasked #115 functions, rejected placements and disjoint GOT constraints."""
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

prev = root.parent/"RE-002-node115-tokio-builder-link/linked-comparison.json"
assert sha(prev.read_bytes()) == proof["builder_sha256"]
earlier = {r["start"] for r in json.loads(prev.read_bytes())["records"]}
measured = {r["start"] for r in proof["records"]}
assert not earlier & measured
for package, digest, start, body, fields in proof["disjoint"]:
    report = root.parent/("RE-002-node115-"+package+"-link")/"linked-comparison.json"
    assert sha(report.read_bytes()) == digest and start not in measured
    row, = [r for r in json.loads(report.read_bytes())["records"] if r["start"] == start]
    stop = row["end"] if "end" in row else start+row["length"]
    assert body == row["sha256"] == sha(node[start-4096:stop-4096])
    assert fields
print("Separate witnesses", len(proof["disjoint"]))
end = 0
for run in proof["runs"]:
    a, b, off = run["first"], run["stop"], run["offset"]
    span = aligned[off:off+b-a]
    assert span == node[a-4096:b-4096] and sha(span) == run["sha256"]
    assert off == end and len([x for x in measured if a <= x < b]) == run["methods"]
    end += len(span)
    print("Aligned span", hex(a), hex(b), run["methods"], "methods", len(span), "bytes")
assert end == len(aligned) == 1728 and len(proof["runs"]) == 2
predictions = proof["readiness_predictions"]
assert len(predictions) == len({r[2] for r in predictions}) == 6
by_start = {r["start"]: r for r in proof["records"]}
for u, i, va, p, slots, occupied, observed, dest in predictions:
    used = set(occupied)
    for t, j, peer, q, digest, ref in observed:
        assert peer != va and ref in slots and ref not in used
        row = by_start[peer]
        assert digest == row["sha256"] and (t, j) == (row["builds"][0]["unit"], row["builds"][0]["section_index"])
        assert struct.unpack_from("<i", node, peer-4096+q)[0]+peer+q+4 == ref
        used.add(ref)
    assert set(slots)-used == {dest}
    assert [k for offset, k, _, addr, _ in by_start[va]["builds"][0]["fields"] if offset == p and addr == dest] == [9]
    assert {r[4] for r in proof["alternatives"] if r[0] == va and r[3] == dest} == used
print("Held-out predictions", len(predictions), "separate observations", sum(len(r[-2]) for r in predictions))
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
        assert p == off and k in (2, 4, 9, 22, 23)
        value = dest if k == 22 else dest+add if k == 23 else dest+add-a-p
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
                struct.pack_into("<i", wrong, p, alt if k == 22 else alt+add if k == 23 else alt+add-a-p)
        assert wrong != target and sha(wrong) == digest and sum(x != y for x, y in zip(wrong, target)) == diff
        alts += 1
        variations += diff
    print(hex(a), hex(b), r["status"], r["before_raw_equal_bytes"], "to", len(candidate), "bytes", len(links), "fields")
assert len(proof["records"]) == 10 and pos == len(raw) == corrupted == 9370
assert (fields, shifts, alts, variations) == (195, 200, 574, 2702)
for status in ("new", "upgrade"):
    records = [r for r in proof["records"] if r["status"] == status]
    print(status, len(records), "FDEs", sum(r["length"] for r in records), "bytes")
print("Raw unlinked", sum(r["before_raw_equal_bytes"] for r in proof["records"]), "linked", len(raw), "different", 0)
print("Field failures", fields, "different bytes", shifts, "alternate failures", alts, "different bytes", variations)
print("Single-bit failures", corrupted)
