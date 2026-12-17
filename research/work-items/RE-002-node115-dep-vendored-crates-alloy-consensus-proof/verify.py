"""Offline RE-002 #3929. Run from the checkout root with assertions enabled."""
import csv
import hashlib
import json
import re
import struct
import tomllib
from pathlib import Path

import capstone as cs

if not __debug__:
    raise RuntimeError("requires assertions")

work = Path("research/work-items")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda data: hashlib.sha256(data).hexdigest()
elf = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(elf) == digest and elf[18:20] == b'>\0'
print("RE-002 #3929 node115", digest, "capstone", cs.__version__)
inv = json.loads((work / "RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((work / "RE-002-build-provenance/provenance-115.json").read_text())
prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-consensus/"
paths = list(re.finditer(re.escape(prefix) + rb"(src/[a-z0-9_/]+\.rs)", elf))
vendor = next(r for r in inv["vendored"] if r["directory"] == "alloy-consensus")
fact = next(r for r in prov["facts"] if r["value"] == dict(dir="alloy-consensus", version_in_path=None))
assert vendor["version_in_path"] is None and inv["target"]["sha256"] == digest
assert sorted(m[1].decode() for m in paths) == vendor["source_files"]
assert len(paths) == fact["evidence"]["occurrences"] == 10
assert paths[0].start() + prefix.index(b"z_vendor") == int(fact["evidence"]["file_offset"], 16)
source = Path("src/node115-db/vendor/alloy-consensus-2.1.1")
assert tomllib.loads((source / "Cargo.toml").read_text())["package"]["version"] == "2.1.1"
print("vendor", len(paths), fact["evidence"], "local vcs", (source / ".cargo_vcs_info.json").read_text().strip())
# Fixed section coordinates for this authenticated PIE. .rela.dyn RELATIVE only.
rel = {a: v for a, t, v in struct.iter_unpack("<QQq", elf[0x6be8:0x16a8b0]) if t == 8}
coords = {}
for m in paths:
    name = m[1].decode()
    data = (source / name).read_bytes()
    lines = data.splitlines()
    points = set()
    for a, v in rel.items():
        if v == m.start():
            n, line, col = struct.unpack_from("<QII", elf, a - 8192 + 8)
            assert n == len(m[0])
            coords[a] = (name, line, col)
            points.add((line, col))
    print(name, sha(data), " ".join(f"{l}:{c}={lines[l-1][c-1:c+9].decode().strip()!r}"
                                    for l, c in sorted(points)))
print("location records", len(coords))

def archive(name, start):
    folder = work / ("RE-002-i3929-" + name)
    meta = json.loads((folder / "census.json").read_text())
    pool = (folder / "bodies.bin").read_bytes()
    assert meta["target_sha256"] == digest and sha(pool) == meta["bodies_sha256"]
    r = next(r for r in meta["records"] if r["start"] == start)
    k = r["source_offset"]
    body = pool[k:k+r["source_body_len"]]
    assert sha(body) == r["source_body_sha256"]
    print(name, r["source_symbol"], sha(body), "offset", k)
    return body, r["relocations"]

alloy, fields = archive("alloy-rlp-vendor-census", 0x1725c50)
writer, slot = archive("harness-same-extent-wave2", 0x17289d0)
assert slot == [dict(offset=59, width=4, kind=4, addend=-4)]
for lock, names in [("RE-002-i3929-alloy-rlp-vendor-census/harness", ["alloy-consensus", "alloy-rlp", "bytes"]),
                    ("RE-002-node115-thinlto-wave2-census/w2b", ["bytes"])]:
    packages = tomllib.loads((work / lock / "Cargo.lock").read_text())["package"]
    for p in packages:
        if p["name"] in names:
            print("comparison lock", p["name"], p["version"], p["checksum"])

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}

def decode(a, size=None):
    r = index[a]
    f = int(r["fde_va"], 16)
    delta, n = struct.unpack_from("<iI", elf, f + 8)
    assert r["section"] == ".text" and f + 8 + delta == a and a+n == int(r["end_va"], 16)
    assert size is None or size == n
    body = elf[a-4096:a-4096+n]
    ins = {i.address-a: i for i in md.disasm(body, a)}
    assert sum(i.size for i in ins.values()) == n
    return body, ins

def ref(i):
    assert i.disp_size == 4 and "rip" in i.op_str
    return i.address + i.size + i.disp

def branches(a, ins):
    edges = {k: i.operands[0].imm-a for k, i in ins.items() if i.group(cs.CS_GRP_JUMP)}
    assert set(edges.values()) <= ins.keys()
    return edges

def compare(body, compiled, records):
    mask = set()
    for r in records:
        assert r["width"] == 4 and r["addend"] == -4
        mask.update(range(r["offset"], r["offset"]+4))
    assert len(body) == len(compiled)
    diff = [k for k, (x, y) in enumerate(zip(body, compiled)) if x != y]
    if not set(diff) <= mask:
        raise ValueError("outside relocation")
    return len(body)-len(diff), len(body)-len(mask), diff

enc = 0x1432bd0
_, code = decode(enc, 348)
assert rel[ref(code[0x17])] == 0x14328c0
assert rel[ref(code[0xc0])] == 0x1432060
assert branches(enc, code)[0x50] == 0x14f
for fn, off, line, col in [(enc, 0x14f, 331, 29), (0x14328c0, 0x154, 114, 9)]:
    _, seq = decode(fn)
    assert coords[ref(seq[off])] == ("src/transaction/legacy.rs", line, col)
    assert rel[ref(seq[off+7])] == 0x1681da0
    print("helper", hex(fn), "legacy.rs", line, col)
for k in [14, 0x56, 0x5a, 0xb4, 0x129, 0x12f, 0x134, 0x139, 0x13e]:
    i = code[k]
    print(hex(i.address), i.mnemonic, i.op_str)
assert [code[k].op_str for k in (14, 0x56, 0x5a)] == [
    "r15, rdx", "r12, qword ptr [r15 + 0x38]", "rbp, qword ptr [r15 + 0x48]"]
for k in [0x134, 0x13e]:
    assert code[k-5].op_str == "esi, 0x80" and code[k].op_str == "rbp"

def check_writer(a, body, grow):
    result = compare(body, writer, slot)
    if a + 63 + struct.unpack_from("<i", body, 59)[0] != grow:
        raise ValueError("wrong grow edge")
    return result

rows = [(0x1756b90, 0x1756bc3, 0x1725c50), (0x22def80, 0x22dfd25, 0x29867d0),
        (0x5ae6250, 0x5ae7178, 0x59f9c40)]
for caller, site, a in rows:
    call = decode(caller)[1][site-caller]
    assert call.mnemonic == "call" and call.operands[0].imm == a
    body, ins = decode(a, 289)
    assert branches(a, ins) == {28:70, 68:72, 75:215, 116:228, 118:131, 143:241, 266:281}
    refs = {k+i.disp_offset: ref(i) for k, i in ins.items() if i.disp_size and "rip" in i.op_str}
    assert sorted(refs) + [285] == [r["offset"] for r in fields]
    assert ins[284].operands[0].imm == 0x63f0a50
    assert rel[refs[20]] == 0x14328c0 and rel[refs[181]] == enc
    assert coords[refs[218]] == ("src/transaction/legacy.rs", 339, 30)
    assert rel[refs[224]] == rel[refs[237]] == 0x1681da0
    assert ins[164].op_str.startswith("rdx,")
    vt = refs[167]
    assert struct.unpack_from("<QQ", elf, vt-8192+8) == (24, 8)
    print(hex(caller), hex(site), "->", hex(a), sha(body), "raw/fixed", compare(body, alloy, fields)[:2])
    print("disp:slot>relative", " ".join(f"{k}:{v:x}>{rel[v]:x}" for k,v in refs.items()), "285:63f0a50")
    sl, one = rel[vt+56], rel[vt+72]
    assert rel[vt+80] == one
    _, bulk = decode(sl, 106)
    data, small = decode(one, 74)
    assert branches(one, small) == {10:34, 72:12}
    assert small[58].mnemonic == bulk[92].mnemonic == "call"
    grow = bulk[92].operands[0].imm
    decode(grow, 142)
    print("slice/byte/grow", hex(sl), hex(one), hex(grow), sha(data), "raw/fixed/diff",
          check_writer(one, data, grow))

assert one == 0x5a8f9f0
for pos, expected in [(16, "outside relocation"), (59, "wrong grow edge")]:
    bad = bytearray(data)
    bad[pos] ^= 1
    try:
        check_writer(one, bad, grow)
    except ValueError as e:
        assert str(e) == expected
        print("rejected XOR 1 at", pos, e)
    else:
        raise AssertionError("accepted corruption")

# Independently test a constant line shift using one unsigned branch per header coordinate.
header = (source / "src/block/header.rs").read_bytes().splitlines()
points = []
for fn, sites in [(0x14268e0, range(0x1426bad, 0x1426c3c, 13)), (0x432b940, [0x432bb43])]:
    _, code = decode(fn)
    for site in sites:
        lea = code[site-fn]
        assert lea.mnemonic == "lea" and lea.op_str.startswith("rdi,")
        assert rel[ref(code[site-fn+7])] == 0x1681da0
        incoming = [i.address for i in code.values() if i.mnemonic in ("ja", "jb") and i.operands[0].imm == site]
        assert incoming
        name, line, col = coords[ref(lea)]
        assert name == "src/block/header.rs"
        points.append((line, col))
        print("header", hex(incoming[0]), code[incoming[0]-fn].mnemonic, hex(site), line, col)
assert len(set(points)) == 12
scores = {d: sum(header[l+d-1][c-1:].startswith(b"length += ") for l,c in points)
          for d in range(-20, 21)}
print("header length += hits", {d:n for d,n in scores.items() if n or d == 0})
assert scores[0] == 0 and [d for d,n in scores.items() if n == 12] == [-3]
