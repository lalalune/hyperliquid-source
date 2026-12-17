"""RE-007 #3916. Run at repository root with assertions enabled."""
import hashlib
import re
import subprocess
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

if not __debug__:
    sys.exit("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == digest
print("RE-007 #3916 node #115", digest, "Capstone", cs.__version__)
sections, header = unwind_index(data)
_, records = eh_frame_records(data, sections)
index = {(h["start"], h["fde"]) for h in header}
bounds = {(r["start"], r["end"]) for r in records if (r["start"], r["fde"]) in index}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(raw, start):
    ins = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == len(raw)
    return ins


def body(lo, hi):
    assert (lo, hi) in bounds
    raw = read_va(data, lo, hi-lo)
    print(f"FDE {lo:x}..{hi:x}", len(raw), hashlib.sha256(raw).hexdigest())
    return decode(raw, lo)


def check(ins, expected):
    for pc, wanted in expected.items():
        i = ins[pc]
        actual = i.mnemonic + " " + i.op_str
        assert actual == wanted, (hex(pc), actual, wanted)
        print(f"{pc:07x} {i.bytes.hex():18} {actual}")


caller = body(0x4473d10, 0x44770e5)
native = body(0x3cc5d00, 0x3cc5ee1)
helper = body(0x4568bd0, 0x4568d1e)
check(caller, {0x4474a92: "call 0x3db8470", 0x4474a9f: "mov rsi, rbx",
               0x4474aa2: "call 0x3cc5d00"})
check(native, {
    0x3cc5d15: "mov r12, qword ptr [rsi + 0x10]",
    0x3cc5d23: "cmp r12, 2", 0x3cc5d27: "jae 0x3cc5d6d",
    0x3cc5d29: "mov rax, qword ptr [r15]",
    0x3cc5d2c: "mov qword ptr [rsp + 0x18], 0",
    0x3cc5d35: "mov qword ptr [rsp + 0x20], r12",
    0x3cc5d3a: "mov qword ptr [rsp + 8], rax",
    0x3cc5d3f: "mov qword ptr [rsp + 0x10], r14",
    0x3cc5d44: "lea rdi, [rsp + 8]", 0x3cc5d49: "xor esi, esi",
    0x3cc5d4b: "call 0x4568bd0", 0x3cc5da5: "je 0x3cc5dc3",
    0x3cc5e20: "jne 0x3cc5dee", 0x3cc5e49: "mov rax, qword ptr [r15]",
    0x3cc5e4c: "cmp rcx, 0x40", 0x3cc5e50: "jbe 0x3cc5e8d",
    0x3cc5e76: "call 0x3892060", 0x3cc5e8d: "mov r12, rcx",
    0x3cc5e90: "jmp 0x3cc5d2c",
})
check(helper, {
    0x4568bdd: "mov rbx, rsi", 0x4568be0: "mov r15, qword ptr [rdi]",
    0x4568be3: "mov rdx, qword ptr [rdi + 0x18]",
    0x4568be7: "cmp rdx, rsi", 0x4568bea: "cmova rbx, rdx",
    0x4568bee: "cmp r15, rbx", 0x4568bf1: "jbe 0x4568cfb",
    0x4568bfa: "mov r12, qword ptr [rdi + 0x10]",
    0x4568c05: "sub rax, rbx", 0x4568c08: "seta cl",
    0x4568c15: "je 0x4568c5c", 0x4568c1d: "jae 0x4568c40",
    0x4568c21: "je 0x4568c66", 0x4568c64: "jmp 0x4568ca3",
    0x4568c6c: "cmp r12, rax", 0x4568c6f: "jbe 0x4568ca3",
    0x4568cb6: "test rbx, rbx", 0x4568cb9: "je 0x4568ce0",
    0x4568cbe: "shl r15, 5", 0x4568cce: "jne 0x4568cf4",
    0x4568ce0: "shl r15, 5", 0x4568cef: "mov eax, 8",
    0x4568cf4: "mov qword ptr [r14 + 8], rax",
    0x4568cf8: "mov qword ptr [r14], rbx",
})
for pc, slot in [(0x4568cc5, 0x64df588), (0x4568ce9, 0x64df4a0)]:
    i = helper[pc]
    assert i.mnemonic == "call" and pc+i.size+i.disp == slot
    print(hex(pc), i.bytes.hex(), "call via", hex(slot))

obj = Path("work/r13/collector.o")
obj.parent.mkdir(exist_ok=True, parents=True)
cmd = ["rustc", "+1.95.0", "--edition=2024", "--crate-type", "lib", "-O",
       "--emit=obj", "src/node115-notional-collector/lib.rs", "-o", str(obj)]
print(*cmd)
subprocess.run(cmd, check=True)
with obj.open("rb") as f:
    elf = ELFFile(f)
    sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if "14from_post_sort" in s.name and s["st_size"]]
    raw = elf.get_section(sym["st_shndx"]).data()
    assert sym["st_value"] == 0 and len(raw) == sym["st_size"]
rust = decode(raw, 0)
print("from_post_sort", len(raw), "bytes", hashlib.sha256(raw).hexdigest())
check(rust, {
    0x38: "je 0x62", 0x53: "cmp r13, 0x40", 0x57: "jbe 0x103",
    0xcd: "je 0x90", 0xfd: "cmp r13, 0x40", 0x101: "ja 0x17e",
    0x106: "cmp rbx, r13", 0x109: "jbe 0x152", 0x11d: "je 0x156",
    0x122: "shl r15, 5", 0x156: "mov r12d, 8",
    0x174: "mov qword ptr [rbp], r13",
})


def exchange(ins, pc, names):
    seq = []
    for _ in range(8):
        i = ins[pc]
        operands = re.sub(r"\b\w+\b", lambda m: names.get(m[0], m[0]), i.op_str)
        seq.append((i.mnemonic, operands))
        pc += i.size
    return seq


for va, offset, rename in [
    (0x3cc5dc3, 0x62, {"rcx": "rax", "rdx": "rcx", "r9": "rsi"}),
    (0x3cc5e22, 0x90, {"rcx": "rax", "r8": "rdx", "r9": "rsi", "r10": "rdi"}),
]:
    expected = exchange(rust, offset, rename)
    assert exchange(native, va, {}) == expected
    for seq, start in [(native, va), (rust, offset)]:
        block = bytearray()
        for _ in range(8):
            block.extend(seq[start + len(block)].bytes)
        print(hex(start), block.hex())
    print(f"{va:x} vs +{offset:x}", rename, "8 instructions match")
    for op, args in expected:
        print(op, args)

# Change the source displacement of the first 16-byte load in a private copy.
pc = 0x3cc5dc3
bad = bytearray(native[pc].bytes)
bad[-1] ^= 8
damaged = decode(bad, pc)
assert exchange(native | damaged, pc, {}) != exchange(rust, 0x62, {
    "rcx": "rax", "rdx": "rcx", "r9": "rsi"})
print("rejected", bad.hex(), damaged[pc].op_str)
