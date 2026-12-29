"""Two offline builds. Verify full FDEs and relocation targets, retaining extent mismatch."""
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
from hashlib import sha256
import capstone
import json
import re
import runpy
import sys

assert __debug__
packet = Path(__file__).resolve().parent
reader = runpy.run_path(str(packet.parent / 'ancestor-batch-exclusion/trace.py'))
src = Path("src/node115-consensus/src/voting/batch_lookup.rs")
flags = ["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib", "-O", "--emit=obj"]
print(check_output(flags[:2]+["-V"], text=True).strip(), *flags)
print(check_output(["objdump", "-v"], text=True).splitlines()[0])
digest = lambda b: sha256(b).hexdigest()
decoder = reader["decoder"]
decoder.detail = True
caller = 0x2e1f740
lengths = {caller: 613, 0x24c87d0: 455, 0x24c4f90: 455}
got = 0x64dfb50


def build(extra=()):
    with TemporaryDirectory() as tmp:
        obj = Path(tmp)/"lookup.o"
        check_output(flags + list(extra) + [src, "-o", obj])
        result = {}
        for line in check_output(["objdump", "-h", obj], text=True).splitlines():
            if ".text." not in line:
                continue
            label = line.split()[1]
            out = Path(tmp)/"raw"
            check_output(["objcopy", "--dump-section", label+"="+str(out), obj])
            rel = check_output(["objdump", "-r", "-j", label, obj], text=True)
            fields = re.findall(r"^([0-9a-f]{16}) +(R_X86_64_\w+) +(\S+)-0x0000000000000004$", rel, re.M)
            assert len(fields) == rel.count("R_X86_64")
            result[label] = (out.read_bytes(), [(int(x, 16), k, s) for x,k,s in fields])
        return result


def check(raw, target, start, reloc):
    # Compare raw runs between relocations. For the caller only, also verify
    # internal jump operands by destination and the two forms of the head load.
    a = b = 0
    events = {f: ("reloc", dest) for f, dest in reloc.items()}
    if start == caller:
        events[0x224] = ("head", None)
        for i in decoder.disasm(raw, 0):
            if i.group(capstone.CS_GRP_JUMP):
                dest = i.operands[0].imm
                if i.address < 0x224 and dest >= 0x22c:
                    events[i.address] = ("jump", (i, dest + 2))
    for off, (kind, arg) in sorted(events.items()):
        n = off - a
        assert n >= 0 and raw[a:off] == target[b:b+n]
        b += n
        if kind == "reloc":
            assert raw[off:off+4] == bytes(4)
            assert start+b+4+int.from_bytes(target[b:b+4], "little", signed=True) == arg
            a, b = off+4, b+4
        elif kind == "jump":
            i, dest = arg
            at = b+i.imm_offset
            assert target[b:at] == i.bytes[:i.imm_offset]
            assert b+i.size+int.from_bytes(target[at:b+i.size], "little", signed=True) == dest
            a, b = off+i.size, b+i.size
        else:
            def ops(code):
                return [(i.mnemonic, i.op_str) for i in decoder.disasm(code, 0)]
            assert ops(raw[off:off+8]) == [("add", "rdx, qword ptr [r12 + 0x1f8]")]
            assert ops(target[b:b+10]) == [("mov", "rax, r12"), ("add", "rdx, qword ptr [rax + 0x1f8]")]
            assert ops(raw[off+8:off+10]) == [("xor", "eax, eax")]
            a, b = off+8, b+10
    assert raw[a:] == target[b:]
    return [hex(x) for x, (k, _) in events.items() if k == "jump"]


objects = build()
assert objects == build()
[main] = [name for name in objects if "6lookup" in name]
labels = {caller: main}
calls = {0xf8: 0x24c87d0, 0x20f: 0x24c4f90}
for off, kind, symbol in objects[main][1]:
    if off in calls:
        assert kind == "R_X86_64_PLT32" and "6search" in symbol
        labels[calls[off]] = symbol
assert set(labels.values()) == set(objects) and len(objects) == 3
records = []
blob = b""
for start, size in lengths.items():
    end = start+size
    print(next(x for x in reader["frames"].splitlines() if "FDE cie=" in x and
               f"pc={start:016x}..{end:016x}" in x))
    base = start-reader["va"]+reader["offset"]
    target = reader["data"][base:base+size]
    label = labels[start]
    raw, fields = objects[label]
    assert len(raw) == (611 if start == caller else size)
    relocs = {}
    for off, kind, sym in fields:
        if kind == "R_X86_64_GOTPCREL":
            assert sym == "memcmp"
            relocs[off] = got
        else:
            assert start == caller and sym == labels[calls[off]]
            relocs[off] = calls[off]
    assert len(relocs) == (4 if start == caller else 5)
    jumps = check(raw, target, start, relocs)
    for pos in range(size):
        changed = bytearray(target)
        changed[pos] ^= 1
        try:
            check(raw, bytes(changed), start, relocs)
        except AssertionError:
            continue
        raise ValueError(("surviving edit", start, pos))
    same = len(raw) == len(target)
    record = dict(target_sha256=reader["digest"], start=hex(start), end=hex(end),
                  size=size, label=label, dependency="rust-alloc" if same else None,
                  source=str(src), source_sha256=digest(src.read_bytes()),
                  compiler_offset=len(blob), compiler_size=len(raw),
                  compiler_sha256=digest(raw), target_body_sha256=digest(target),
                  raw_equal=raw == target, raw_matched_bytes=sum(x==y for x,y in zip(raw,target)) if same else None,
                  result="relocation-qualified" if same else "extent-mismatch",
                  relocations=fields, destinations=relocs, shifted_jumps=jumps,
                  target_byte_flips_detected=size)
    records.append(record)
    print(json.dumps(record))
    print("target", target.hex())
    blob += raw
for name, value in [("compiler.hex", blob.hex()+"\n"), ("bodies.json", json.dumps(records,indent=2)+"\n")]:
    path = packet/name
    if sys.argv[1:] == ["--emit"]:
        path.write_text(value, encoding="utf-8")
    assert path.read_text(encoding="utf-8") == value
