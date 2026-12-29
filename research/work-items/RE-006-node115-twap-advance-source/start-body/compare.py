"""Compare complete start owners. Never execute a target instruction."""
import json
import runpy
import subprocess
import sys
from pathlib import Path

from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

here = Path(__file__).resolve().parent
work = Path(sys.argv[1])
c = runpy.run_path(str(here.parent / "start-tracker/check.py"))["c"]
md, digest = c["md"], c["digest"]


def run(*args):
    return subprocess.check_output(args, text=True)


source = here / "start.rs"
for name in ("start.rs", "cases.rs", "../../../../src/node115-packed-millis/lib.rs"):
    print(name, digest((here / name).read_bytes()))
print(run("objdump", "--version").splitlines()[0])
wide = sys.argv[2] == "wide"
objects = []
for i in range(2):
    obj = work / f"start{i}.o"
    run("rustc", "--edition", "2021", "-O", "--cfg", sys.argv[2], "--emit=obj", source, "-o", obj)
    objects.append(obj.read_bytes())
assert objects[0] == objects[1]
print("identical objects", digest(objects[0]))
out = work / "text"
run("objcopy", "-O", "binary", "-j", ".text.start", obj, out)
raw = out.read_bytes()
assert len(raw) == 667
print(run("objdump", "-drw", "-Mintel", "-j", ".text.start", obj).split("Disassembly")[1].rstrip())
rel = run("objdump", "-r", "-j", ".text.start", obj).split("OFFSET")[1]
records = [line.split() for line in rel.splitlines()[1:] if line.strip()]
roles = ["describe", "grow_one", "memcpy", "enqueue", "lookup", "resolve", "insert",
         "release", "_Unwind_Resume", "panic_in_cleanup"]
rust = list(md.disasm(raw, 0))
calls = [i for i in rust if i.mnemonic == "call"]
for i, role, (offset, kind, symbol) in zip(calls, roles, records, strict=True):
    assert int(offset, 16) == i.address + i.size - 4
    assert role in symbol and symbol.endswith("-0x0000000000000004")
    direct = role == "_Unwind_Resume"
    assert kind == "R_X86_64_" + ("PLT32" if direct else "GOTPCREL")
    assert i.bytes == (b"\xe8" if direct else b"\xff\x15") + bytes(4)

# Only straight-line record assembly is compared by store provenance.
# Each token denotes one byte of input or a literal. No address aliasing.
def stores(block):
    regs = {"rax": ("ms", 0), "rbx": ("id", 0)}
    writes = {}
    origins = {"rsi": "request", "r12": "user", "r13": "due", "rbp": "time"}
    for i in block:
        a, b = i.operands
        if i.mnemonic == "xorps":
            assert i.op_str == "xmm0, xmm0"
            regs["xmm0"] = ("zero", 0)
            continue
        assert i.mnemonic in ("mov", "movups", "movaps", "movabs")
        if a.type == X86_OP_REG:
            r = i.reg_name(a.reg)
            assert r in ("eax", "rax", "ecx", "rcx", "xmm0", "xmm1")
            if b.type == X86_OP_IMM:
                assert i.mnemonic == "movabs" and r == "rax"
                value = ("constant", b.imm)
            else:
                assert b.type == X86_OP_MEM and not b.mem.index and a.size == b.size
                value = (origins[i.reg_name(b.mem.base)], b.mem.disp)
            if r.startswith(("e", "r")):
                for alias in ("e", "r"):
                    regs.pop(alias+r[1:], None)
            regs[r] = value
        else:
            assert a.type == X86_OP_MEM and not a.mem.index
            assert i.reg_name(a.mem.base) == "rsp"
            if b.type == X86_OP_IMM:
                value = ("constant", b.imm)
            else:
                assert b.type == X86_OP_REG and a.size == b.size
                value = regs[i.reg_name(b.reg)]
            for j in range(a.mem.disp, a.mem.disp+a.size):
                assert j not in writes
                writes[j] = (value, j-a.mem.disp)
    return writes


spans = [(62, 80), (83, 95), (107, 116)]
special = {n for a, b in spans for n in range(a, b)}
expected = [stores(rust[a:b]) for a, b in spans]
assert [len(x) for x in expected] == [104, 56, 40]


def check(body, base, destinations):
    target = list(md.disasm(body, base))
    assert len(target) == len(rust) == 146
    assert sum(i.size for i in target) == len(body)
    assert sum(i.size for i in rust) == len(raw)
    assert body[:238] == raw[:238]
    edges = []
    for n, (t, r) in enumerate(zip(target, rust)):
        if n in special:
            continue
        if r.mnemonic != "call":
            assert t.bytes == r.bytes
            if t.mnemonic.startswith("j"):
                assert next(j for j, i in enumerate(target) if i.address == t.operands[0].imm) == next(
                    j for j, i in enumerate(rust) if i.address == r.operands[0].imm)
            continue
        assert t.mnemonic == "call"
        indirect = len(edges) in (1, 2, 9)
        assert t.bytes[:-4] == (b"\xff\x15" if indirect else b"\xe8")
        addr = t.address+t.size+t.disp if indirect else t.operands[0].imm
        edges.append(addr)
    assert edges == destinations
    for (a, b), want in zip(spans, expected):
        assert stores(target[a:b]) == want


c["relative"](0x64df4c0, 0x1680cab)
for row in c["rels"]:
    if row.startswith("00000000064df508 "):
        assert "GLOB_DAT" in row and "memcpy@" in row
        print(row)
        break
else:
    raise AssertionError("missing memcpy")
meta = []
for (base, insert, *_), (detail, slot, grow, lookup, resolve, release) in zip(c["pairs"], [
    (0x5182b60, 0x64e5a28, 0x59630a0, 0x4dc5ad0, 0x4da6d70, 0x5a3e1d0),
    (0x5182640, 0x64e4f88, 0x5962310, 0x4dc2040, 0x4da7360, 0x5a40ae0),
], strict=True):
    if (base == 0x5a10b10) != wide:
        continue
    c["relative"](slot, grow)
    destinations = [detail, slot, 0x64df508, 0x4ecb990, lookup, resolve, insert,
                    release, 0x63f0a50, 0x64df4c0]
    body = c["get"](base, 661)
    check(body, base, destinations)
    print(hex(base), "matching stores", [len(x) for x in expected])
    for j in (0x47, 0x8a, 0xcd, 0x112, 0x144, 0x17e, 0x1a8, 0x1b4, 0x1d2, 0x210,
              0x227, 0x241, 0x249, 0x261, 0x291):
        bad = bytearray(body)
        bad[j] ^= 1
        try:
            check(bad, base, destinations)
        except (AssertionError, KeyError, ValueError):
            print("rejected", hex(base+j))
        else:
            raise AssertionError(hex(j))
    meta.append(dict(
        label=f"TWAP start {base:#x}", component="orderbook", dependency=None,
        target_sha256=digest(c["data"]), start=base, end=base+len(body), size=len(body),
        target_body_sha256=digest(body), source_sha256=digest(source.read_bytes()),
        source=dict(file=sys.argv[2]+".hex", offset=0, length=len(raw), sha256=digest(raw)),
        comparison_mode="extent-mismatch", raw_equal=False, exact_prefix=238,
        references=[dict(role=k, target=hex(v), source_offset=int(off,16), kind=kind,
                         symbol=sym) for k,v,(off,kind,sym) in zip(roles,destinations,records)]))
(work/(sys.argv[2]+".hex")).write_text(raw.hex()+"\n", encoding="utf-8")
(work/(sys.argv[2]+".json")).write_text(json.dumps(meta, indent=2)+"\n", encoding="utf-8")
