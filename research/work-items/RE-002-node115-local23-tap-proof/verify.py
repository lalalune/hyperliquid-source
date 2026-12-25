"""Static #115 JournalInner BitVec producer/consumer check. Run at repository root."""
import hashlib
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")


def sha(data):
    return hashlib.sha256(data).hexdigest()


vendor = Path("src/node115-db/vendor")
bv = "bitvec-1.1.1/src/"
for path, snippets in [
    ("tap-1.0.1/Cargo.toml", ['name = "tap"', 'version = "1.0.1"', 'license = "MIT"']),
    ("tap-1.0.1/src/pipe.rs", ["#[inline(always)] fn pipe<R>(self, func: impl FnOnce(Self) -> R) -> R where Self: Sized, R: Sized, { func(self) }"]),
    ("bitvec-1.1.1/Cargo.toml", ['[dependencies.tap] version = "1"']),
    (bv + "vec.rs", ["let mut out = Self::with_capacity(len); unsafe { out.set_len(len); out.as_raw_mut_slice().fill_with"]),
    (bv + "vec/api.rs", ["use tap::Pipe;", "capacity .pipe(crate::mem::elts::<T>) .pipe(Vec::<T>::with_capacity) .pipe(ManuallyDrop::new)",
                         ".checked_mul(mem::bits_of::<T>())", ".saturating_sub(self.bitspan.head().into_inner() as usize)",
                         "assert!( new_len <= capa,"]),
    (bv + "mem.rs", ["bits / width + (bits % width != 0) as usize"]),
    (bv + "ptr/span.rs", ["self.len >> Self::LEN_HEAD_BITS", "const LEN_HEAD_BITS: usize = 3;"]),
]:
    data = (vendor / path).read_bytes()
    assert all(s in " ".join(data.decode().split()) for s in snippets), path
    print(path, sha(data))

stream = open("artifacts/node/115/hl-node", "rb")
digest = sha(stream.read())
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
elf = ELFFile(stream)
assert elf["e_machine"] == "EM_X86_64"


def read(va, n, section=".text"):
    sec = elf.get_section_by_name(section)
    off = va - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - n
    stream.seek(sec["sh_offset"] + off)
    return stream.read(n)


md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
cie = read(0x103d604, 25, ".eh_frame")
assert cie[8:14] == b"\x01zPLR\0" and cie[24] == 0x1b
ins = {}
start = 0x5be65f0
for fde, va, size in [(0x13c93a4, start, 1168), (0x13c951c, 0x5be7360, 521),
                      (0x13c962c, 0x5be7910, 1263)]:
    # These CIEs use pcrel sdata4.
    length, back, delta, span = struct.unpack("<IIiI", read(fde, 16, ".eh_frame"))
    assert fde + 4 - back == 0x103d604 and length >= 12
    assert (fde + 8 + delta, span) == (va, size)
    block = read(va, size)
    decoded = list(md.disasm(block, va))
    assert sum(i.size for i in decoded) == size
    ins.update((i.address, i) for i in decoded)
    print("FDE %x text %x+%d" % (fde, va, size), sha(block))

windows = json.loads(Path("research/byte-windows/dep-vendored-crates-06.json").read_bytes())["windows"]
w, = [r for r in windows if r["id"] == "node115-i3929-dw4-5be65f0"]
s = w["source"]
record = json.loads(Path(w["evidence"]).read_bytes())["records"][39]
assert record["id"] == w["id"] and "JournalInner" in record["source_symbol"]
assert (w["start"], w["end"], s["length"]) == (start, start + 1168, 1168)
source = Path(s["path"]).read_bytes()[s["offset"]:s["offset"] + 1168]
target = read(start, 1168)
assert len(source) == len(target)
assert sha(source) == s["body_sha256"] == record["source_body_sha256"]
assert sha(target) == w["target_body_sha256"] == record["target_body_sha256"]
diff = {i for i, pair in enumerate(zip(target, source)) if pair[0] != pair[1]}
fields = {r["offset"] + j for r in record["relocations"] for j in range(r["width"])}
assert len(diff) == 112 and diff <= fields
print("wave4", record["source_symbol"], sha(source))
print("raw equal", 1168-len(diff), "of 1168; relocation bytes", len(fields), "outside differences", len(diff-fields))
print("raw differing offsets (hex)", " ".join("%x" % i for i in sorted(diff)))

rela = {p: a for p, t, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}


def edge(code, pc, slot, dest):
    i = code[pc]
    assert i.operands[-1].mem.base == X86_REG_RIP
    assert pc + i.size + i.disp == slot and rela[slot] == dest, "binding"


def check(code):
    def seq(pc, *expected):
        for op in expected:
            i = code[pc]
            assert i.mnemonic + " " + i.op_str == op, hex(pc)
            pc += i.size

    for pc, dest in [(0x5be7983, start), (0x5be7dc9, 0x5be7360)]:
        seq(pc, "lea rdi, [rsp + 0x2e0]", f"call {dest:#x}")
    seq(0x5be6601, "mov rbx, rdi")
    seq(0x5be7369, "mov rbx, rdi")
    bits = code[0x5be6781].operands[-1].imm
    assert bits == 300
    count = (bits + 63) // 64
    seq(0x5be6756, f"mov edi, {8*count:#x}")
    edge(code, 0x5be675b, 0x64df480, 0x6355830)
    seq(0x5be6761, "test rax, rax", "je 0x5be6a0b", "mov qword ptr [rsp + 0x18], rax",
        "mov qword ptr [rsp + 0x20], 0", f"mov qword ptr [rsp + 0x28], {count}",
        "mov qword ptr [rsp + 0x48], 0x12c", "lea ecx, [rax*8]", "and ecx, 0x38",
        f"mov edx, {64*count:#x}", "sub rdx, rcx", "mov qword ptr [rsp], rdx",
        f"cmp ecx, {64*count-bits+1:#x}")
    assert code[0x5be67a3].mnemonic == "movabs" and code[0x5be67ad].mnemonic == "lea"
    seq(0x5be67b2, "jae 0x5be69c2", f"mov qword ptr [rsp + 0x20], {bits<<3:#x}",
        "and rax, 0xfffffffffffffff8", "xorps xmm0, xmm0", "movups xmmword ptr [rax + 0x10], xmm0",
        "movups xmmword ptr [rax], xmm0", "mov qword ptr [rax + 0x20], 0",
        "mov rax, qword ptr [rsp + 0x28]", "mov qword ptr [rsp + 0x10], rax",
        "mov rax, qword ptr [rsp + 0x18]", "mov qword ptr [rsp], rax",
        "mov rax, qword ptr [rsp + 0x20]", "mov qword ptr [rsp + 8], rax")
    seq(0x5be684f, "mov rax, qword ptr [rsp + 0x10]", "mov qword ptr [rbx + 0xa8], rax",
        "movaps xmm0, xmmword ptr [rsp]", "movups xmmword ptr [rbx + 0x98], xmm0")
    seq(0x5be69c2, "lea rax, [rsp + 0x48]", "mov qword ptr [rsp + 0x50], rax")
    seq(0x5be69d8, "mov rcx, rsp", "mov qword ptr [rsp + 0x60], rcx")
    seq(0x5be6a0b, "mov edi, 8", "mov esi, 0x28")
    edge(code, 0x5be6a15, 0x64df498, 0x141e264)
    edge(code, 0x5be69ec, 0x64bfac0, 0x4403c6)
    edge(code, 0x5be69f8, 0x64df6b8, 0x1680e80)
    seq(0x5be7447, "mov rax, qword ptr [rbx + 0x98]", "mov rcx, qword ptr [rbx + 0xa0]",
        "mov rdi, rax", "and rdi, 0xfffffffffffffff8", "cmp rcx, 7", "ja 0x5be7477")
    seq(0x5be7477, "mov rsi, qword ptr [rbx + 0xa8]", "test rsi, rsi", "je 0x5be748f",
        "shl rsi, 3", "xor edx, edx")
    edge(code, 0x5be7489, 0x64df4a0, 0x635de30)


check(ins)
n, line, col = struct.unpack("<QII", read(0x64bfac8, 16, ".data.rel.ro"))
assert (n, line, col) == (59, 447, 3)
assert read(0x4403c6, n, ".rodata").endswith(b"z_vendor/bitvec/src/vec/api.rs")
fmt = ins[0x5be69e5]
assert read(fmt.address + fmt.size + fmt.disp, 38, ".rodata") == b"\x1ebit-vector capacity exceeded: \xc0\x03 > \xc0\0"
print("bitvec/src/vec/api.rs", line, col, "RELATIVE 64bfac0 -> 4403c6")
for lo, hi in [(0x5be6756, 0x5be67f4), (0x5be684f, 0x5be6866), (0x5be69c2, 0x5be69fe),
               (0x5be6a0b, 0x5be6a1b), (0x5be7447, 0x5be748f), (0x5be7983, 0x5be7990),
               (0x5be7dc9, 0x5be7dd6)]:
    for pc, i in ins.items():
        if lo <= pc < hi:
            print("%x %s %s %s" % (pc, i.bytes.hex(), i.mnemonic, i.op_str))
for tag in range(8):
    head = (tag * 8) & 56
    assert (head >= ins[0x5be67a0].operands[-1].imm) == (300 > 320-head)
for slot in (0x64df480, 0x64df498, 0x64df6b8, 0x64df4a0):
    print("RELATIVE %x -> %x" % (slot, rela[slot]))
print("tag controls 0..7 pass 0..2 reject 3..7")
for pc, reason in [(0x5be6778, "0x5be6778"), (0x5be7483, "0x5be7483"), (0x5be69ec, "binding")]:
    raw = bytearray(ins[pc].bytes)
    raw[-4 if pc == 0x5be6778 else -1] ^= 1
    mutated, = md.disasm(bytes(raw), pc)
    try:
        check({**ins, pc: mutated})
    except AssertionError as err:
        assert str(err) == reason
        print("rejected %x %s %s" % (pc, raw.hex(), reason))
    else:
        raise AssertionError("mutation accepted")
