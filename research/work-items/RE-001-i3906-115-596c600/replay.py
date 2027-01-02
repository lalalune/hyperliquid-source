"""Static #115 byte origins for one entry. Run with python3 -I."""
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_MEM

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x596c600
END = 0x596caf5
if not __debug__:
    raise SystemExit("assertions required")
with NODE.open("rb") as f:
    if not (hashlib.file_digest(f, "sha256").hexdigest() == SHA):
        raise AssertionError()

    def read(off, n):
        f.seek(off)
        b = f.read(n)
        if not (len(b) == n):
            raise AssertionError()
        return b

    # GNU readelf -wf, section .eh_frame at VA=file 0xca6ed8.
    rec = 0xca6ed8 + 0x6eaf54
    size, back, rel, length = struct.unpack("<IIiI", read(rec, 16))
    cie = rec + 4 - back
    if not ((size, cie) == (80, 0xca6ed8 + 0x39672c)):
        raise AssertionError()
    if not (read(cie + 8, 6) == b"\x01zPLR\0" and read(cie + 24, 1) == b"\x1b"):
        raise AssertionError()
    if not ((rec + 8 + rel, length) == (START, END - START)):
        raise AssertionError()
    body = read(START - 4096, length)
    caller = read(0x4bffc10 - 4096, 0x4c00429 - 0x4bffc10)
    if not (read(0x45a0ec, 4) == b"User"):
        raise AssertionError()
    if not (read(0x9385ec, 13) == b"duplicate key"):
        raise AssertionError()

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
if not (any(i.address == 0x4bffd45 and i.mnemonic == "call" and
           i.operands[0].imm == START for i in md.disasm(caller, 0x4bffc10))):
    raise AssertionError()
ins = {i.address: i for i in md.disasm(body, START)}
if not (sum(i.size for i in ins.values()) == length):
    raise AssertionError()
print(HERE.name, SHA, "capstone", cs.__version__)
print("0x4bffd45 ->", hex(START), hex(END), length, hashlib.sha256(body).hexdigest())
for pc, dest in [(0x596c7a8, 0x479cce0), (0x596c82f, 0x4973dc0),
                 (0x596c960, 0x4dbdc20), (0x596cab6, 0x4891b10)]:
    if not (ins[pc].mnemonic == "call" and ins[pc].operands[0].imm == dest):
        raise AssertionError()
for pc, dest in [(0x596c7a1, 0x45a0ec), (0x596caaa, 0x9385ec)]:
    i = ins[pc]
    if not (i.mnemonic == "lea" and pc + i.size + i.operands[1].mem.disp == dest):
        raise AssertionError()
if not (ins[0x596c7ad].op_str == "byte ptr [rsp + 0x48], 9"):
    raise AssertionError()
if not (ins[0x596c834].op_str == "ebp, dword ptr [rsp + 0x6c]"):
    raise AssertionError()
if not (ins[0x596c838].op_str == ins[0x596c906].op_str == "ebp, ebp"):
    raise AssertionError()
for pc, branch in [(0x596c7bb, "jne"), (0x596c83a, "je"), (0x596c908, "je"),
                   (0x596c91a, "jne")]:
    if not (ins[pc].mnemonic == branch):
        raise AssertionError()

# Follow the actual branch targets from the key return through the last
# payload store. Track data moves only. Addresses are relative to rsp,
# result rbx or the indexed row base. 0 means no known input origin.
def trace(path):
    stack = bytearray(0x138)
    # Distinguish copied stack holes from absent stores.
    stack[0x30:0x32] = bytes([201, 202])
    stack[0xe0:0xe2] = bytes([203, 204])
    stack[0x48:0x68] = bytes(range(1, 33))
    row = bytearray(72)
    result = bytearray(40)
    regs = {"ebx": bytes(4)}  # remaining count
    aliases = dict(ax="rax", al="rax", eax="rax", dx="rdx", edx="rdx", dl="rdx",
                   cx="rcx", ecx="rcx", r14d="r14")

    def reg(op):
        name = i.reg_name(op.reg)
        return aliases.get(name, name.rstrip("bd") if name.startswith("r1") else name)

    def memory(op):
        if not (op.type == X86_OP_MEM):
            raise AssertionError()
        m = op.mem
        base = i.reg_name(m.base)
        if base == "rax":
            if not (i.reg_name(m.index) == "rcx" and m.scale == 8):
                raise AssertionError()
            return row, m.disp
        if not (not m.index):
            raise AssertionError()
        if base == "rdx":
            return stack, 0xe2 + m.disp
        if base == "rbx":
            return result, m.disp
        if not (base == "rsp"):
            raise AssertionError()
        return stack, m.disp

    pc = 0x596c7ad
    stop = 0x596ca69 if path.endswith("error") else 0x596c761
    for _ in range(160):
        if pc == stop:
            return bytes(result[8:] if path.endswith("error") else row)
        i = ins[pc]
        pc += i.size
        if i.mnemonic in ("jne", "je", "jmp"):
            take = {0x596c7bb: path == "key-error", 0x596c83a: path == "value-error",
                    0x596c908: False, 0x596c91a: path == "push",
                    0x596c92e: True, 0x596c9dd: True}[i.address]
            if take:
                pc = i.operands[0].imm
            continue
        if i.mnemonic == "call":
            if not (i.address in (0x596c82f, 0x596c928)):
                raise AssertionError()
            for r in ("rax", "rcx", "rdx", "xmm0", "xmm1"):
                regs.pop(r, None)
            if i.address == 0x596c82f:
                stack[0x48:0x78] = bytes(range(64, 112))
            continue
        if i.mnemonic in ("cmp", "test", "xor", "lea"):
            if i.address == 0x596c844:
                if not (i.op_str == "rdx, [rsp + 0xe2]"):
                    raise AssertionError()
            continue
        if not (i.mnemonic in ("mov", "movzx", "movsd", "movss", "movlps", "movups", "movaps")):
            raise AssertionError()
        dst, src = i.operands
        if src.type == X86_OP_REG:
            data = regs[reg(src)][:dst.size]
        else:
            buf, off = memory(src)
            data = bytes(buf[off:off + src.size])
        if dst.type == X86_OP_REG:
            regs[reg(dst)] = data.ljust(dst.size, b'\0')
        else:
            buf, off = memory(dst)
            if not (len(data) == dst.size):
                raise AssertionError()
            buf[off:off + dst.size] = data
    raise AssertionError(path)


paths = {p: trace(p) for p in ("push", "grow", "key-error", "value-error")}
for name, data in paths.items():
    print(name, data.hex())
if not (paths["push"] == paths["grow"]):
    raise AssertionError()
if not (paths["push"][20:24] == bytes([201, 202, 203, 204])):
    raise AssertionError()
want = paths["push"][:20] + bytes(4) + paths["push"][24:] + paths["key-error"] + paths["value-error"]
rust = ["rustup", "run", "1.95.0", "rustc"]
copy = shutil.which("gobjcopy") or "objcopy"
print(subprocess.check_output(rust + ["-V"], text=True).strip())
print(subprocess.check_output([copy, "--version"], text=True).splitlines()[0])
with tempfile.TemporaryDirectory() as tmp:
    subprocess.run(rust + ["--edition=2021", "--crate-type=lib", "--target",
                           "x86_64-unknown-linux-gnu", "--emit=obj", "-O",
                           HERE / "projection.rs", "-o", "projection.o"], cwd=tmp, check=True)
    subprocess.run([copy, "-O", "binary", "-j", ".witness", "projection.o", "origins"],
                   cwd=tmp, check=True)
    got = (Path(tmp) / "origins").read_bytes()
if not (got == want):
    raise AssertionError()
print("Rust origin agreement 68 mapped row bytes + 4 unspecified + 32 + 32 error bytes")
for name, a, b in [("key permutation", 1, 7), ("value starts early", 22, 24),
                   ("wrong error source", 72, 104)]:
    bad = bytearray(got)
    bad[a], bad[b] = bad[b], bad[a]
    diff = [j for j in range(len(want)) if bad[j] != want[j]]
    if not (diff == [a, b]):
        raise AssertionError()
    print("rejected", name, diff)
