#!/usr/bin/env python3
"""RE-011 #3918. Offline static comparison. Only check.rs is run."""
import bisect
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone

if not __debug__:
    raise SystemExit("Run without -O")
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
WORK = ROOT / "work/i3918-pair-a"
WORK.mkdir(parents=True, exist_ok=True)
os.environ.update(TMPDIR=str(WORK), LC_ALL="C", RUSTUP_NO_UPDATE_CHECK="1")
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GATE, READ = 0x46dc450, 0x38e3cf0
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
def sha(b):
    return hashlib.sha256(b).hexdigest()



result = dict(packet=P.name, target_sha256=SHA, inputs={}, frames={},
              windows=2, newly_compared=1, raw_equal=1, normalized_only=1, unmatched=0)
raw = []


def load(path):
    data = path.read_bytes()
    result["inputs"][str(path.relative_to(ROOT))] = sha(data)
    return data


def section(path, name):
    rows = subprocess.check_output(["readelf", "-WS", path], text=True).splitlines()
    row, = [s.split("]")[1].split() for s in rows if f"] {name} " in s]
    return tuple(int(n, 16) for n in row[2:5])


with NODE.open("rb") as src:
    elf = mmap.mmap(src.fileno(), 0, access=mmap.ACCESS_READ)
assert sha(elf) == SHA
print(P.name, SHA)
base, off, size = section(NODE, ".text")
hdr, hdr_off, hdr_size = section(NODE, ".eh_frame_hdr")
eh, eh_off, eh_size = section(NODE, ".eh_frame")
assert hdr == hdr_off and eh == eh_off and elf[hdr:hdr+4] == bytes.fromhex("011b033b")
def i32(p):
    return struct.unpack_from("<i", elf, p)[0]



assert hdr + 4 + i32(hdr+4) == eh and 12 + 8*i32(hdr+8) == hdr_size


def frame(pc):
    # datarel sdata4 header, pcrel sdata4 FDE, each cross-checked against its CIE.
    idx = bisect.bisect_right(range(i32(hdr+8)), pc, key=lambda i: hdr+i32(hdr+12+8*i))-1
    start, f = (hdr+x for x in struct.unpack_from("<ii", elf, hdr+12+8*idx))
    n, back, rel, span = struct.unpack_from("<IIii", elf, f)
    cie = f+4-back
    assert eh <= cie < f and f+4+n <= eh+eh_size and i32(cie+4) == 0
    assert elf[cie+8:cie+17] == b"\x01zR\0\x01\x78\x10\x01\x1b" or (
        elf[cie+8:cie+19] == b"\x01zPLR\0\x01\x78\x10\x07\x9b" and elf[cie+24] == 0x1b)
    assert f+8+rel == start and base <= start <= pc < start+span <= base+size
    result["frames"][hex(start)] = dict(end=hex(start+span), offset=hex(start-base+off),
        cie=hex(cie), fde=hex(f), record=elf[f:f+4+n].hex())
    return start, start+span


def code(a, b):
    return elf[a-base+off:b-base+off]


def body(a):
    start, end = frame(a)
    assert a == start
    return code(a, end)


def decode(buf, a):
    lines = list(md.disasm_lite(buf, a))
    assert sum(x[1] for x in lines) == len(buf)
    return lines


def dump(title, buf, a, lo=0, hi=1 << 64):
    raw.append(title)
    for va, n, op, args in decode(buf, a):
        if lo <= va < hi:
            raw.append(f"{va:08x} {buf[va-a:va-a+n].hex():24} {op} {args}".rstrip())


def archived(family, length):
    d = P.parent / f"RE-002-node115-indexmap-{family}-link"
    rec = json.loads(load(d/"linked-comparison.json"))
    blob = load(d/"linked-code.bin")
    assert rec["target_sha256"] == SHA
    matched = {}
    for r in rec["records"]:
        if r["length"] == length:
            a = int(r["id"].split("-")[-1], 16)
            b = blob[r["offset"]:r["offset"]+length]
            assert sha(b) == r["linked_sha256"] and b == body(a)
            matched[a] = b
    return matched


# Choose the 96-byte row with a split 20-byte key in the archived Rust probes.
probes = archived("bucket-sites", 290)
hashes = archived("hash-calls", 363)
assert len(probes) == 3 and len(hashes) == 4
layout = {("lea", "rbx, [rdi + rdi*2]"), ("shl", "rbx, 5"),
          ("movdqu", "xmm4, xmmword ptr [r8 + rbx + 0x48]"),
          ("movd", "xmm5, dword ptr [r8 + rbx + 0x58]")}
probe, = [a for a, b in probes.items() if layout <= {i[2:] for i in decode(b, a)}]
dump("Selected archived probe", probes[probe], probe, probe+0x81, probe+0xa4)
excluded = [frame(GATE), frame(READ)]
assert excluded == [(GATE, GATE+127), (READ, READ+1275)]
# Search E8 rel32 in the three disjoint text ranges. Validate from FDE starts.
sites = []
callers = []
for lo, hi in ((base, READ), (READ+1275, GATE), (GATE+127, base+size)):
    p = lo-base+off
    while (p := elf.find(b"\xe8", p, hi-base+off-4)) >= 0:
        va = base+p-off
        dst = va+5+i32(p+1)
        p += 1
        if dst not in (GATE, probe):
            continue
        start, end = frame(va)
        assert lo <= start and va+5 <= end <= hi
        seq = decode(code(start, va+5), start)
        assert seq[-1] == (va, 5, "call", hex(dst))
        if dst == GATE:
            callers.append((start, va))
            dump("CoreWriter call", body(start), start, va-12, va+13)
        else:
            prev = [i for i in seq[:-1] if i[2] == "call"][-1]
            assert va-prev[0] <= 32 and ("mov", "rsi, rax") in [i[2:] for i in seq if i[0] > prev[0]]
            sites.append((start, prev[0], int(prev[3], 16), va, dst))
            dump("Outside hash/probe", code(start, va+5), start, prev[0]-24)
assert callers == [(0x38bf120, 0x38c0205)] and len(sites) == 4
hasher, = {s[2] for s in sites}
assert hasher in hashes
dump("Selected archived hash", hashes[hasher], hasher, hasher+0x60, hasher+0x80)
result.update(outside_pairs=[[hex(x) for x in s] for s in sites], gate_caller=hex(callers[0][1]))
print(f"Outside pairs {len(sites)}/4 -> {hasher:#x}, {probe:#x}. CoreWriter xref {callers[0][1]:#x}")


def build(tmp):
    def run(*args, data=None):
        return subprocess.check_output(args, cwd=tmp, input=data)
    for f in ["gate.rs", "layout.rs", "check.rs"]:
        (tmp/f).write_bytes(load(P/f))
    rust = ["rustc", "+1.95.0", "--edition=2024", "-Ccodegen-units=1"]
    run(*rust, "-O", "-Crelocation-model=static", "--crate-type=lib", "--emit=obj", "gate.rs")
    syms = run("readelf", "-Ws", "gate.o")
    assert re.search(rb"\b0{16}\s+127 FUNC\s+GLOBAL DEFAULT\s+\d+ contains_user\b", syms)
    rel = run("readelf", "-Wr", "gate.o")
    entries = re.findall(rb"^([0-9a-f]+)\s+\w+\s+R_X86_64_(\w+)\s+0+ (\w+) - 4$", rel, re.M)
    assert [(int(o, 16), t, s) for o,t,s in entries] == [
        (94,b"PLT32",b"address_hash"), (108,b"PLT32",b"get_index_of")]
    assert section(tmp/"gate.o", ".rela.text.contains_user")[2] == 48
    run("ld", "--build-id=none", "--entry=contains_user", f"-Ttext={GATE:#x}",
        f"--defsym=address_hash={hasher:#x}", f"--defsym=get_index_of={probe:#x}", "gate.o", "-o", "linked")
    assert section(tmp/"linked", ".text")[::2] == (GATE, 127)
    for inp, sec, out in [("gate.o", ".text.contains_user", "unlinked.bin"), ("linked", ".text", "linked.bin")]:
        run("objcopy", "-O", "binary", "-j", sec, inp, out)
    run(*rust, "-Clink-arg=gate.o", "check.rs", "-o", "check")
    checks = run("./check", data=load(P.parent/"RE-011-i3918-corewriter-user-gate/hashed.tsv"))
    tables = b"\n".join(line.rstrip() for line in (syms+rel).splitlines()) + b"\n"
    return {f:(tmp/f).read_bytes() for f in ["gate.o","linked","unlinked.bin","linked.bin"]}, tables, checks


builds = []
for _ in range(2):
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        builds.append(build(Path(tmp)))
assert builds[0] == builds[1]
art, tables, checks = builds[0]
result["boundary_tests"] = checks.decode().strip()
print("Two identical objects and static links.", checks.decode().strip())
result.update(builds=[{k:sha(v) for k,v in b[0].items()} for b in builds])


def compare(a, src, offsets, remaining):
    target = body(a)
    assert len(src) == len(target)
    mask = {i for r in remaining for i in range(r["offset"], r["offset"]+r["width"])}
    assert len(mask) == 4*len(remaining) and all(0 <= i < len(src) for i in mask)
    def diffs(b):
        return [i for i, (x,y) in enumerate(zip(b, target, strict=True)) if x != y]

    def accepts(b):
        return len(b) == len(target) and set(diffs(b)) <= mask

    insns = {i[0]: i[1:] for i in decode(src, a)}
    assert {("movdqu", "xmm0, xmmword ptr [rax + 0x48]"),
            ("movdqu", "xmm1, xmmword ptr [rax + 0x48]")} & {i[1:] for i in insns.values()}
    assert ("movd", "xmm2, dword ptr [rax + 0x58]") in {i[1:] for i in insns.values()}
    out = bytearray(src)
    fields = []
    for o, dest in zip(offsets, (hasher, probe), strict=True):
        assert insns[a+o-1][:2] == (5, "call")
        assert src[o-1:o+4] == b"\xe8\0\0\0\0" and not set(range(o, o+4)) & mask
        field = struct.pack("<i", dest-(a+o+4))
        out[o:o+4] = field
        fields.append(dict(call=hex(a+o-1), offset=o, encoded=field.hex(), to=hex(dest)))
    assert accepts(out) and not accepts(src) and not accepts(out[:-1])
    wrong = []
    for o, correct, others in zip(offsets, (hasher, probe), (hashes, probes), strict=True):
        for alt in sorted((set(others)-{correct}) | {correct+8}):
            bad = out.copy()
            struct.pack_into("<i", bad, o, alt-(a+o+4))
            assert not accepts(bad)
            wrong.append([o, hex(alt)])
    for i in set(range(len(out)))-mask:
        bad = out.copy()
        bad[i] ^= 1
        assert not accepts(bad)
    before, after = diffs(src), diffs(out)
    result[hex(a)] = dict(length=len(out), unlinked_sha256=sha(src), placed_sha256=sha(out),
        target_sha256=sha(target), differences_before=before, differences_after=after,
        equal_before=len(out)-len(before), equal_after=len(out)-len(after), calls=fields,
        remaining_relocations=remaining, wrong_destinations_rejected=wrong,
        flipped_bytes_rejected=len(out)-len(mask), truncated_rejected=True)
    print(f"{a:#x} raw {len(out)-len(before)} -> {len(out)-len(after)}/{len(out)}, "
          f"{len(remaining)} remaining fields. Rejected {len(wrong)} destinations, "
          f"{len(out)-len(mask)} byte flips and truncation.")
    return bytes(out)


gate = art["unlinked.bin"]
assert compare(GATE, gate, (94,108), []) == art["linked.bin"]
dump("Unlinked Rust", gate, 0)
dump("Node 115 / GNU ld (identical)", body(GATE), GATE)
assert len(decode(gate, 0)) == 40
assert [i[0] for i in decode(gate, 0) if i[2] == "ret"] == [62, 65, 126]

# Retain the initial operand-order miss as a recompiled negative control.
with tempfile.TemporaryDirectory(dir=WORK) as path:
    d = Path(path)
    (d/"layout.rs").write_bytes((P/"layout.rs").read_bytes())
    (d/"gate.rs").write_text((P/"gate.rs").read_text(encoding="utf-8").replace("key == &(*map.rows).key", "&(*map.rows).key == key"), encoding="utf-8")
    subprocess.run(["rustc","+1.95.0","--edition=2024","-Ccodegen-units=1","-O",
                    "-Crelocation-model=static","--crate-type=lib","--emit=obj","gate.rs"], cwd=d,check=True)
    subprocess.run(["objcopy","-O","binary","-j",".text.contains_user","gate.o","reverse.bin"],cwd=d,check=True)
    rev = (d/"reverse.bin").read_bytes()
    delta = [i for i, (x,y) in enumerate(zip(rev,gate,strict=True)) if x!=y]
    assert delta and max(delta) < 94
    result["reversed_equality"] = dict(sha256=sha(rev), unlinked_difference_offsets=delta, raw=rev.hex())
    print("Rejected reversed equality at unlinked offsets", delta)

old = P.parent / "RE-011-node115-evm-identity-batch-2"
prior = json.loads(load(old/"records.json"))
assert prior["target"]["sha256"] == SHA
record, = [r for r in prior["records"] if r["start"] == READ]
assert record["end"] == READ+1275 and record["target_body_sha256"] == sha(body(READ))
at = record["source_offset"]
src = load(old/"body.bin")[at:at+1275]
assert sha(src) == record["source_body_sha256"]
rels = record["relocations"]
assert len(rels) == 28 and all(r["width"] == 4 for r in rels)
pair = [r for r in rels if r["symbol"].startswith("_ZN8indexmap")]
assert [(r["offset"],r["kind"],r["addend"],r["symbol"].split("$GT$")[-1]) for r in pair] == [
    (611,4,-4,"4hashE"), (625,4,-4,"12get_index_ofE")]
result["precompile_source_fields"] = pair
partial = compare(READ, src, (611,625), [r for r in rels if r not in pair])
assert result[hex(READ)]["equal_after"] == 1176
assert result[hex(READ)]["differences_before"] == record["comparison"]["raw_difference_offsets"]
for title,b in [("Archived Rust",src),("Predicted",partial),("Node 115",body(READ))]:
    dump(title+" 0x0810", b, READ, 0x38e3e99, 0x38e3edf)
    dump(title+" 0x0810 calls", b, READ, 0x38e3f44, 0x38e3f6d)

outputs = {"records.json": (json.dumps(result, indent=2)+"\n").encode(),
           "disassembly.txt": ("\n".join(raw)+"\n").encode()+tables,
           "gate.bin":art["linked.bin"], "unlinked.bin":gate, "precompile.bin":partial}
assert sys.argv[1:] in ([], ["--record"])
for name,data in outputs.items():
    if sys.argv[1:]:
        (P/name).write_bytes(data)
    else:
        assert (P/name).read_bytes() == data, name
print("PASS", "recorded" if sys.argv[1:] else "reproduced", ", ".join(outputs))
