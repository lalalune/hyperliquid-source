"""Verify unmasked #115 functions, rejected placements and all unwind boundaries in the contiguous run."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import re
import subprocess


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

prev = root.parent/"RE-002-node115-tokio-readiness-link/linked-comparison.json"
assert sha(prev.read_bytes()) == proof["readiness_sha256"]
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
run = proof["contiguous"]
lo, hi = run["first"], run["stop"]
assert (lo, hi) == (0x5cdbf20, 0x5cfeea0)
assert sha(aligned) == run["sha256"] and aligned == node[lo-4096:hi-4096]
pat = re.compile(rb"^([a-f0-9]+) +[a-f0-9]+ +[a-f0-9]+ FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)")
fde = []
with subprocess.Popen(["readelf", "--debug-dump=frames", "artifacts/node/115/hl-node"],
                      stdout=subprocess.PIPE) as readelf:
    for line in readelf.stdout:
        match = pat.search(line)
        if not match:
            continue
        offset, start, end = [int(x, 16) for x in match.groups()]
        if start < hi and end > lo:
            fde.append((start, end, offset+0xca6ed8))
    assert readelf.wait() == 0
assert sorted(fde) == [tuple(row[:3]) for row in run["sources"]]
assert len(fde) == run["methods"] == 424
previous, padding = lo, 0
confirmed = set()
for start, end, _, path, pos, digest in run["sources"]:
    assert previous <= start < end and end <= hi
    if start != previous:
        assert start == (previous+15)&-16
        assert aligned[previous-lo:start-lo] == b"\xcc"*(start-previous)
        padding += start-previous
    if path == "linked-code.bin":
        confirmed.add(start)
        src = raw
    else:
        assert path.startswith("research/work-items/")
        src = (root.parents[2]/path).read_bytes()
    packet = src[pos:pos+end-start]
    assert packet == aligned[start-lo:end-lo] and digest == sha(packet)
    previous = end
assert aligned[previous-lo:] == b"\xcc"*(hi-previous)
padding += hi-previous
assert confirmed == measured and len(aligned) == 143232
assert padding == run["padding"] == 3154 and run["function_bytes"] == len(aligned)-padding == 140078
print("GNU readelf confirmed", len(fde), "FDEs", hex(lo), hex(hi), len(aligned), "bytes", padding, "padding")

u, i, p, q, off, source, relaxed, alternate, wrong_sha, changed = proof["acquire_tls"]
row, = [r for r in proof["records"] if (r["builds"][0]["unit"], r["builds"][0]["section_index"]) == (u, i)]
body = bytearray(node[row["start"]-4096:row["end"]-4096])
assert len(bytes.fromhex(source)) == len(bytes.fromhex(relaxed)) == 16 and body[p-4:q+4].hex() == relaxed
assert struct.unpack_from("<i", body, q)[0] == off-proof["tls"]["size"]
body[p-4:q+4] = bytes.fromhex(alternate)
assert struct.unpack_from("<i", body, q)[0] == off-proof["tls"]["size"]+8
assert sha(body) == wrong_sha != row["sha256"] and changed == 1
print("TLSGD and PLT32 control", hex(row["start"]), "offset", off, "different bytes", changed)
slots, wheel, other, refs, free = proof["tcp_assertion"]
used = {wheel, other}
for va, p, dest, digest in refs:
    assert va not in measured and dest not in used
    _, end, _ = next(t for t in fde if t[0] == va)
    assert digest == sha(node[va-4096:end-4096])
    assert struct.unpack_from("<i", node, va-4096+p)[0]+va+p+4 == dest
    used.add(dest)
assert set(slots)-used == {free}
assert {r[4] for r in proof["alternatives"] if r[0] == row["start"] and r[3] == free} == used
print("Acquire slot", hex(free), "alternatives", len(used))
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
    if not links:
        assert build["control_sha256"] == sha(bytes([candidate[0] ^ 1])+candidate[1:])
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
assert len(proof["records"]) == 22 and pos == len(raw) == corrupted == 6672
assert (fields, shifts, alts, variations) == (189, 193, 46, 134)
for status in ("new", "upgrade"):
    records = [r for r in proof["records"] if r["status"] == status]
    print(status, len(records), "FDEs", sum(r["length"] for r in records), "bytes")
print("Raw unlinked", sum(r["before_raw_equal_bytes"] for r in proof["records"]), "linked", len(raw), "different", 0)
print("Field failures", fields, "different bytes", shifts, "alternate failures", alts, "different bytes", variations)
print("Single-bit failures", corrupted)
