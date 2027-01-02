# SPDX-License-Identifier: MIT
"""Check selected static control paths and compare independent Rust events."""
import csv
import hashlib
import io
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.structs import DWARFStructs

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = open("artifacts/node/115/hl-node", "rb")
if not (hashlib.file_digest(target, "sha256").hexdigest() == digest):
    raise AssertionError()
target.seek(0)
elf = ELFFile(target)
if not (elf["e_machine"] == "EM_X86_64"):
    raise AssertionError()
md = Cs(CS_ARCH_X86, CS_MODE_64)
base, inner = 0x4f122c0, 0x5b0c670
twin = 0x4f152a0
callers = {0x5a6e1e0: (base, [0x5a6ea10]), 0x4e47900: (twin, [0x4e47a7c, 0x4e47b9b])}
wanted = {base, twin, inner, *callers}
with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 0): r for r in csv.DictReader(f, delimiter="\t")
             if int(r["start_va"], 0) in wanted}


def read(va, size):
    target.seek(next(elf.address_offsets(va, size)))
    data = target.read(size)
    if not (len(data) == size):
        raise AssertionError()
    return data


def body(start):
    row = index[start]
    fde = int(row["fde_va"], 0)
    # These #115 FDEs use signed PC-relative initial locations and LSDAs.
    off, size, aug, rel = struct.unpack("<iIBi", read(fde+8, 13))
    lsda = fde+17+rel
    if not (fde+8+off == start and start+size == int(row["end_va"], 0)):
        raise AssertionError()
    if not (aug == 4 and lsda == int(row["lsda_va"], 0)):
        raise AssertionError()
    decoded = list(md.disasm(read(start, size), start))
    if not (sum(i.size for i in decoded) == size):
        raise AssertionError()
    ins = {i.address: i.mnemonic+" "+i.op_str for i in decoded}
    return ins, read(lsda, 256)


def sites(data):
    buf = io.BytesIO(data)
    leb = DWARFStructs(True, 32, 8).Dwarf_uleb128("").parse_stream
    if not (buf.read(2) == b"\xff\x9b"):
        raise AssertionError()
    leb(buf)
    if not (buf.read(1) == b"\x01"):
        raise AssertionError()
    end = leb(buf) + buf.tell()
    rows = []
    while buf.tell() < end:
        rows.append(tuple(leb(buf) for _ in range(4)))
    if not (buf.tell() == end):
        raise AssertionError()
    return rows


def landing(rows, offset):
    (pad,) = [p for a, n, p, action in rows if a <= offset < a+n and action == 0]
    return pad


def path(ins, start, *expected):
    keys = iter(k for k in sorted(ins) if k >= start)
    for pos, op in enumerate(expected):
        k = next(keys)
        if not (pos or k == start):
            raise AssertionError()
        if not (ins[k] == op):
            raise AssertionError((hex(k), ins[k], op))


def wrapper(start, callback, ins, table):
    rows = sites(table)
    delta = start-base
    def at(a, *ops):
        path(ins, a+delta, *ops)
    def branch(op, a):
        return f"{op} {a+delta:#x}"
    if not (len(rows) == 25):
        raise AssertionError()
    at(0x4f122df, "cmp byte ptr [rsi + 0x20], 0", branch("je", 0x4f12346))
    at(0x4f1234c, f"call {callback:#x}", "mov rax, rbx")
    if not (landing(rows, 0x8c) == 0):
        raise AssertionError()
    at(0x4f1268b, "inc rbp", "mov qword ptr fs:[r14 + 0x18], rbp")
    at(0x4f12889, "cmp byte ptr [rsp + 0x7c], 0", "mov rbx, qword ptr [rsp + 0xd8]",
       branch("jne", 0x4f12af9))
    # Diagnostic write unwinds via the snapshot destructor. Both arms join
    # the release pad with BPL set. The payload call clears it first.
    write = ins[0x4f12ad2+delta]
    if not (write.startswith("call qword ptr [rip + ")):
        raise AssertionError()
    disp = int(write.split(" + ")[1][:-1], 0)
    if not (0x4f12ad8 + delta + disp == 0x64df4b8):
        raise AssertionError()
    diag = base + landing(rows, 0x4f12ad2-base)
    at(diag, "mov r14, rax", "mov rax, qword ptr [rsp + 0xb8]", "mov bpl, 1",
       "test rax, rax", branch("je", 0x4f12bda))
    at(0x4f12b6a, branch("jmp", 0x4f12bda))
    at(0x4f12af9, "xor ebp, ebp", "mov rdi, rbx", "mov rsi, qword ptr [rsp]",
       f"call {callback:#x}", "lea rdi, [rsp + 0x80]", "call 0x4ecd950", branch("jmp", 0x4f12351))
    pad = base + landing(rows, 0x842)
    if not (pad == 0x4f12bd7):
        raise AssertionError()
    at(pad, "mov r14, rax", "lea rdi, [rsp + 0x80]", "call 0x4ecd950", "test bpl, bpl",
       "mov rbp, qword ptr [rsp]", branch("jne", 0x4f12c45), branch("jmp", 0x4f12c80))
    at(0x4f12c45, "mov r15, qword ptr [rbp + 8]", "mov rbx, qword ptr [rbp + 0x10]",
       "inc rbx", "mov rdi, r15")
    at(0x4f12c60, "cmp rbx, 1", branch("je", 0x4f12c77), "lea r12, [rdi + 0x18]",
       "dec rbx", "call 0x5b0c670", "mov rdi, r12", branch("jmp", 0x4f12c60),
       "mov rax, qword ptr [rbp]", "test rax, rax", branch("jne", 0x4f12c88),
       "mov rdi, r14", "call 0x63f0a50")
    return f"{start:#x} diag->{diag+delta:#x} apply->{pad+delta:#x} release then conditional drop"


def element(ins, table):
    if not (landing(sites(table), 0x4e) == 0x89):
        raise AssertionError()
    path(ins, 0x5b0c682, "mov rax, qword ptr [rdi + 0x10]", "test rax, rax", "je 0x5b0c6c5")
    path(ins, 0x5b0c6a7, "add r15, 0x70", "cmp r13, 1", "je 0x5b0c6c5")
    tag = int(ins[0x5b0c6b1].split(", ")[1], 0)
    path(ins, 0x5b0c6b1, f"cmp word ptr [rbx + r15], {tag:#x}", "je 0x5b0c6a0",
         "lea rdi, [rbx + r15]", "call 0x5b1b250", "jmp 0x5b0c6a0")
    path(ins, 0x5b0c720, "mov r12, rbx", "sub r12, rbp", "neg r13", "jmp 0x5b0c739")
    path(ins, 0x5b0c730, "add r12, 0x70", "dec r13", "je 0x5b0c701",
         f"cmp word ptr [r12], {tag:#x}", "je 0x5b0c730", "mov rdi, r12",
         "call 0x5b1b250", "jmp 0x5b0c730")
    return tag


print(digest)
for caller, (callee, expected) in callers.items():
    code, _ = body(caller)
    hits = [a for a, op in code.items() if op == f"call {callee:#x}"]
    if not (hits == expected):
        raise AssertionError()
    for hit in hits:
        if not ("xor ecx, ecx" in [op for a, op in code.items() if hit-12 <= a < hit]):
            raise AssertionError()
        print(f"{hit:#x} -> {callee:#x} ecx=0")
for addr, cb in [(base, 0x4fcb590), (twin, 0x4fcac10)]:
    code, table = body(addr)
    print(wrapper(addr, cb, code, table))
    # In-memory controls only. Redirect the payload LSDA pad by one
    # byte, then replace the conditional environment drop with its inverse.
    bad = bytearray(table)
    leb_pad = bytes([0x97, 0x12])  # +0x917, ULEB128
    pos = table.index(bytes([0xbb, 0x10, 0x0c]) + leb_pad) + 3
    bad[pos] ^= 1
    if not (landing(sites(bad), 0x842) != landing(sites(table), 0x842)):
        raise AssertionError()
    branch = addr + (0x4f12bee - base)
    for name, ops, data in [
        ("payload pad -1", code, bad),
        ("inverted ownership", code | {branch: code[branch].replace("jne", "je")}, table),
    ]:
        try:
            wrapper(addr, cb, ops, data)
        except AssertionError:
            print(name, "rejected")
        else:
            raise AssertionError(name)
sentinel = element(*body(inner))
print(f"inner stride=112 skip={sentinel:#x} normal and suffix")

# Contract at the wrapper boundary. The artificial callback either parks
# its argument outside the guard or destroys it immediately (element).
def drops(depth):
    tags = [418, 417, 418, 419, 418, 0, 162, 65535, 418]
    return " ".join(f"{i}={t:x}@{depth}" for i,t in enumerate(tags) if t != sentinel)


expected = [
    "empty policy@1 caught@0",
    f"bypass apply@0 caught@0 {drops(0)}",
    f"before policy@1 {drops(0)} caught@0",
    f"during policy@1 apply@1 caught@0 {drops(0)}",
    f"return policy@1 apply@1 return@0 {drops(0)}",
    f"element policy@1 apply@1 {drops(1)} caught@0",
    f"nested policy@2 {drops(1)} caught@1",
]
actual = Path(sys.argv[1]).read_text().splitlines()
if not (actual == expected):
    raise AssertionError(actual)
print(*actual, sep="\n")
for mutant in sys.argv[2:]:
    lines = Path(mutant).read_text().splitlines()
    if not (len(lines) == len(expected) and lines != expected):
        raise AssertionError()
    print(Path(mutant).name, "rejected", [a.split()[0] for a,b in zip(expected,lines) if a != b])
