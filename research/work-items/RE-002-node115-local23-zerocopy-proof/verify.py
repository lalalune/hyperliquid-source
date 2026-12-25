"""RE-002 #3929. Static storage provenance and compile-only source witness."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_MEM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).parent
vendor = Path("src/net-utils/vendor")
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = target.read_bytes()
assert hashlib.sha256(raw).hexdigest() == digest
print("RE-002 #3929 node115", digest)
print("base 60f37a3dbb139b1a97a439870818732b3143ad35")
with target.open("rb") as stream:
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
    code = elf.get_section_by_name(".text")
    unwind = elf.get_section_by_name(".eh_frame")
    rel = elf.get_section_by_name(".rela.dyn").data()


def read(section, va, n):
    off = va - section["sh_addr"]
    assert 0 <= off <= section["sh_size"] - n
    p = section["sh_offset"] + off
    return raw[p:p+n]


cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
ins = {}
for fde, start, end in [(0xfd7944, 0x5bb9340, 0x5bb9622),
                        (0x104af3c, 0x1501360, 0x15016f0),
                        (0xfd7aa8, 0x5bba800, 0x5bbb030),
                        (0xfd7b4c, 0x5bbb630, 0x5bbb994)]:
    delta, size = struct.unpack("<iI", read(unwind, fde+8, 8))
    assert fde+8+delta == start and size == end-start
    body = read(code, start, size)
    decoded = list(cs.disasm(body, start))
    assert sum(i.size for i in decoded) == size
    ins.update((i.address, i) for i in decoded)
    print(f"fde={fde:x} {start:x}..{end:x} {len(decoded)} insns sha256={hashlib.sha256(body).hexdigest()}")


def span(a, b):
    while a < b:
        i = ins[a]
        yield i
        a += i.size
    assert a == b


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def check(a, expected):
    i = ins[a]
    assert i.mnemonic + " " + i.op_str == expected
    show(i)


# Direct path with a warm feature cache and sign bit set in AX.
check(0x15013aa, "lea rax, [r14 + 0x10]")
check(0x15013ae, "lea rdi, [r14 + 0x120]")
for i in span(0x15013b5, 0x15013df):
    assert not {"rax", "rdi", "r14"} & {i.reg_name(r) for r in i.regs_access()[1]}
check(0x15013df, "mov esi, 6")
check(0x15013e4, "mov rdx, rax")
call = ins[0x15013e7]
show(call)
m = call.operands[0].mem
assert call.mnemonic == "call" and call.reg_name(m.base) == "rip"
slot = call.address + call.size + m.disp
assert [(t, v) for a, t, v in struct.iter_unpack("<QQq", rel) if a == slot] == [(8, 0x5bba800)]
print(f"RELATIVE {slot:x} -> 5bba800")
for a, b in [(0x5bba800, 0x5bba829), (0x5bbaf85, 0x5bbaf97)]:
    for i in span(a, b):
        assert not {"rdi", "esi", "rsi", "rdx"} & {i.reg_name(r) for r in i.regs_access()[1]}
        assert i.mnemonic != "call"
check(0x5bba81a, "je 0x5bbaf66")
check(0x5bba820, "test ax, ax")
check(0x5bba823, "js 0x5bbaf85")
check(0x5bbaf92, "jmp 0x5bbb630")
check(0x5bbb630, "vmovdqa xmm5, xmmword ptr [rdi + 0x20]")
check(0x5bbb635, "mov rax, qword ptr [rdi + 0x20]")
check(0x5bbb8a9, "vmovdqa xmmword ptr [rdi + 0x20], xmm0")
check(0x5bb944d, "jne 0x5bb9598")
check(0x5bb9471, "mov edi, 0x170")
check(0x5bb947f, "je 0x5bb95c6")
check(0x5bb952c, "mov qword ptr [rax + 0x150], 0x10000")
check(0x5bb9558, "mov qword ptr [rbx], rax")


def memory(i, operand):
    assert operand.type == CS_OP_MEM and not operand.mem.index
    return i.reg_name(operand.mem.base), operand.mem.disp


def trace(change=None):
    # Unique tags at the initializer join, even for equal-valued bytes.
    stack = {p: None for p in range(8)}
    box, regs = {}, {}
    for p in range(48):
        stack[64+p] = p
    moves = [*span(0x5bb9453, 0x5bb9471), *span(0x5bb94fd, 0x5bb952c)]
    for i in moves:
        if i.address == 0x5bb94fd:
            regs.clear()  # caller-saved across allocation
        if change == i.address:
            i = corrupt(i)
        if change is None:
            show(i)
        dst, src = i.operands
        assert i.mnemonic in ("movaps", "movups", "mov") and dst.size == src.size
        if src.type == CS_OP_MEM:
            base, off = memory(i, src)
            assert base == "rsp"
            regs[i.reg_name(dst.reg)] = [stack[p] for p in range(off, off+src.size)]
        else:
            base, off = memory(i, dst)
            data = regs[i.reg_name(src.reg)]
            assert len(data) == dst.size
            buf = {"rsp": stack, "rax": box}[base]
            buf.update(enumerate(data, off))
    tags = [box.get(0x120+j) for j in range(48)]
    if tags != list(range(48)):
        raise ValueError("staging mismatch at state byte " + str(next(j for j in range(48) if tags[j] != j)))
    assert [box[j] for j in range(0x118, 0x120)] == [None]*8

    # Inspect all explicit uses of the overlapping loads, including aliases.
    feeds, wide, duplicated = [], {}, []
    for i in span(0x5bbb630, 0x5bbb994):
        if change == i.address:
            i = corrupt(i)
        names = [i.reg_name(o.reg) if o.type == CS_OP_REG else "" for o in i.operands]
        if not set(names) & {"ymm3", "ymm4", "xmm3", "xmm4"}:
            continue
        if change is None:
            show(i)
        if i.mnemonic == "vmovdqu":
            base, off = memory(i, i.operands[1])
            assert base == "rdi" and i.operands[1].size == 32
            wide[names[0]] = tags[off:off+32]
        elif i.mnemonic == "vinserti128":
            dst, src, low, _ = names
            assert low == "x"+src[1:]
            lanes = wide[src].copy()
            pos = 16*(i.operands[3].imm & 1)
            lanes[pos:pos+16] = wide[src][:16]
            first = {"ymm6": 0, "ymm7": 16}[dst]
            duplicated.append(dst)
            if lanes != list(range(first, first+16))*2:
                raise ValueError("wrong upper lane in " + dst)
        else:
            assert i.mnemonic == "vpaddd" and names[2] in ("xmm3", "xmm4")
            store = ins[i.address+i.size]
            assert store.mnemonic == "vmovdqu" and store.reg_name(store.operands[1].reg) == names[0]
            base, off = memory(store, store.operands[0])
            assert base == "rdx" and store.operands[0].size == 16
            if change is None:
                show(store)
            feeds.append((off, wide["y"+names[2][1:]][:16]))
    assert duplicated == ["ymm6", "ymm7"]
    assert feeds == [(64*k+16+j, list(range(j, j+16))) for k in range(4) for j in (0, 16)]
    if change is None:
        print("state tags 0..47 ordered; padding tags consumed=0")
        print("feed addend tags -> box output", " ".join(f"{v[0]}..{v[-1]}->{off+16:#x}" for off, v in feeds))


def corrupt(i):
    data = bytearray(i.bytes)
    if i.mnemonic == "movups":
        data[i.disp_offset] -= 8
    else:
        data[-1] ^= 1
    bad, = cs.disasm(bytes(data), i.address)
    show(bad)
    return bad


trace()
for address, reason in [(0x5bb9512, "staging mismatch at state byte 0"),
                        (0x5bbb67e, "wrong upper lane in ymm6"),
                        (0x5bbb684, "wrong upper lane in ymm7")]:
    try:
        trace(address)
    except ValueError as error:
        assert str(error) == reason
        print("rejected", error)
    else:
        raise AssertionError("control accepted")

# Use the actual union macro and original consumer type, without linking.
zero = vendor / "zerocopy-0.8.66"
ppv = vendor / "ppv-lite86-0.2.21"
guts = vendor / "rand_chacha-0.3.1/src/guts.rs"
for file in (zero/"Cargo.toml", zero/"src/macros.rs", ppv/"Cargo.toml",
             ppv/"src/x86_64/mod.rs", guts, packet/"layout.rs"):
    print(hashlib.sha256(file.read_bytes()).hexdigest(), file.name if file.parent == packet else file)
assert "zerocopy::cryptocorrosion_derive_traits!" in (ppv/"src/x86_64/mod.rs").read_text()
with tempfile.TemporaryDirectory(dir="work") as out:
    def compile_metadata(name, source, version, *args):
        subprocess.run(["rustc", "+1.95.0", "--edition", "2021", "--crate-type", "lib",
                        "--target", "x86_64-unknown-linux-gnu", "--emit", "metadata",
                        "--cap-lints", "allow", "--out-dir", out, "--crate-name", name,
                        *args, source], check=True,
                       env=dict(os.environ, CARGO_PKG_VERSION=version, TMPDIR=out))
        return f"{name}={out}/lib{name}.rmeta"

    z = compile_metadata("zerocopy", zero/"src/lib.rs", "0.8.66", "--cfg", 'feature="simd"')
    p = compile_metadata("ppv_lite86", ppv/"src/lib.rs", "0.2.21", "--extern", z,
                         "--cfg", 'feature="std"')
    compile_metadata("layout", packet/"layout.rs", "0.3.1", "--extern", p,
                     "--extern", z, "-L", "dependency="+out)
print("rustc 1.95.0 x86_64-unknown-linux-gnu metadata PASS FromBytes+IntoBytes slot=16/16 state=48/16 b,c,d=0,16,32")
