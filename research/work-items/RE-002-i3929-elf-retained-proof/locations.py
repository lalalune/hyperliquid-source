"""Compare the compiler Location records reached through RIP-relative LEAs."""
import bisect
from collections import defaultdict
from hashlib import sha256
import lzma
from pathlib import Path
import struct
import sys

import capstone
import numpy as np

sys.path.insert(0, "tools")
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("Linux AMD64 node #115", u.SHA256)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
starts = sorted(t.fdes)
prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-trie/src/"
audit = Path("research/work-items/RE-002-node115-data-objects/objects.tsv.xz")


def raw(sec, va, n):
    at = t._offset(sec, va)
    assert t._offset(sec, va+n-1) == at+n-1
    return t.data[at:at+n]


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def accepts(value, record, pointer):
    return value == (record, pointer)


def collect():
    result = {}
    with lzma.open(audit, "rt") as rows:
        for row in rows:
            a, size, kind, compared, _ = row.split("\t")
            if (size, kind, compared) != ("24", "panic location", "0"):
                continue
            va = int(a, 16)
            b = raw(".data.rel.ro", va, 24)
            zero, length, line, column = struct.unpack("<QQII", b)
            ptr = int(t.slots[va], 16)
            path = raw(".rodata", ptr, length)
            if not path.startswith(prefix):
                continue
            assert zero == 0 and [j for j in range(24) if va+j in t.slots] == [0]
            result[va] = b, path
    return result


def sources():
    root = Path(sys.argv[1])
    for path in [*sorted((root/"release/deps").glob("hl_at_probe-*.rcgu.o")), root/"leaf.o"]:
        o = u.Object(path.read_bytes())
        for names, s, x, n in o.functions():
            if x or len(o.section(s)) != n:
                continue
            for k, ref in sorted(o.relocations(s).items()):
                if ref[0] != 2:
                    continue
                ds, start = o.place(ref)
                if not ds or start != -4 or len(o.section(ds)) != 24 or sorted(o.relocations(ds)) != [0]:
                    continue
                kind, j, add = o.relocations(ds)[0]
                _, _, ps, off, _ = o.syms[j]
                if kind != 1 or not ps:
                    continue
                b = o.section(ds)
                length = struct.unpack_from("<Q", b, 8)[0]
                name = o.section(ps)[off+add:off+add+length]
                if path == root/"leaf.o" and "18rlp_payload_length" not in names[0]:
                    continue
                if name.startswith(prefix):
                    assert len(name) == length and b[:8] == bytes(8)
                    yield (b, name), (o, s, names[0], k)


def references():
    sec = t.secs[".text"]
    candidates = defaultdict(list)
    for p in range(0, sec["size"]-3, 1 << 20):
        n = min(1 << 20, sec["size"]-3-p)
        va = sec["address"]+p
        d = np.ndarray((n,), "<i4", t.data, sec["offset"]+p, (1,))
        points = d+np.arange(va+4, va+4+n)
        for j in np.flatnonzero((points >= min(records)) & (points <= max(records))):
            a = int(points[j])
            if a in records:
                ip = va+int(j)+4
                f = starts[bisect.bisect_right(starts, ip-4)-1]
                candidates[f].append((ip, a))
    for f, items in sorted(candidates.items()):
        code = body(f)
        ins = {i+n: (i, op, args) for i, n, op, args in md.disasm_lite(code, f)}
        for end, a in items:
            if end in ins:
                ip, op, args = ins[end]
                if op == "lea" and "[rip " in args:
                    yield a, f, ip, end-4-f


records = collect()
assert len(records) == 187
source = defaultdict(list)
for value, info in sources():
    source[value].append(info)
seen, matched, aligned, functions = set(), set(), set(), set()
count = 0
for a, f, ip, k in references():
    b, path = records[a]
    ptr = int(t.slots[a], 16)
    count += 1
    seen.add(a)
    matches = source.get((b, path), [])
    qualified = [(o, s, name, j) for o, s, name, j in matches
                 if k == j and u.same_code(o.section(s), [(r, 4) for r in o.relocations(s)], body(f))]
    if qualified:
        aligned.add(a)
        functions.add(f)
    row = (qualified or matches)
    print("ref", hex(a), hex(ptr), path[len(prefix):].decode(), b.hex(),
          hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"]), hex(ip), k, bool(qualified))
    if row:
        matched.add(a)
        if a == 0x64857b0:
            assert all("18rlp_payload_length" in item[2] for item in row)
            assert (f, ip) == (0x430d990, 0x4313d81)
        o, s, name, j = row[0]
        print("source", name, len(o.section(s)), sha256(o.section(s)).hexdigest(), j)
        template = next(value for value, entries in source.items() if row[0] in entries)
        assert accepts(template, b, path)
        assert not accepts(template, b[:-1], path)
        assert not accepts(template, b[:16]+bytes([b[16] ^ 1])+b[17:], path)
        assert not accepts(template, b, raw(".rodata", ptr+1, len(path)))
print("totals", len(seen), len(matched), len(aligned), len(functions))
print("unseen", sorted(hex(a) for a in records.keys()-seen))
print("unmatched", sorted(hex(a) for a in seen-matched))

assert count == 208 and seen == matched == records.keys()
assert len(aligned) == 33 and len(functions) == 25
