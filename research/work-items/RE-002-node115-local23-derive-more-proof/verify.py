"""RE-002 #3929. Static ELF inspection and native licensed-source probe."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tomllib

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")

def sha(data):
    return hashlib.sha256(data).hexdigest()

node = Path("artifacts/node/115/hl-node")
with node.open("rb") as stream:
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
    assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("node115", digest)
    elf = ELFFile(stream)
    def read(name, va, n):
        section = elf.get_section_by_name(name)
        offset = va - section["sh_addr"]
        assert 0 <= offset <= section["sh_size"] - n
        stream.seek(section["sh_offset"] + offset)
        return stream.read(n)

    start = 0x38e3b40
    caller = 0x38be030
    row = 0x646e620
    body = read(".text", start, 429)
    dispatch = read(".text", caller, 1124)
    key = read(".data.rel.ro", row, 20)
    assert key == (0x809).to_bytes(20, "big")
    rela = {slot: target for slot, info, target in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}
    assert rela[row + 24] == start
    for fde, addr, size in [(0xe335b4, caller, len(dispatch)), (0x121f9f0, start, len(body))]:
        delta, span = struct.unpack("<iI", read(".eh_frame", fde + 8, 8))
        assert (fde + 8 + delta, span) == (addr, size)
        print(f"fde {fde:x} {addr:x}..{addr+span:x} {size}")

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
def decode(data, base):
    ins = {i.address: i for i in md.disasm(data, base)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins

def rip(i):
    return i.address + i.size + i.disp

def check(ins, va, sequence):
    for text in sequence.split("|"):
        i = ins[va]
        assert i.mnemonic + " " + i.op_str == text, (hex(va), i.mnemonic, i.op_str, text)
        va += i.size

d = decode(dispatch, caller)
check(d, 0x38be056, "mov qword ptr [rsp + 0x10], rdi")
check(d, 0x38be13f,
      "mov eax, dword ptr [r10 + 0x10]|"
      "xor rax, 0x9080000|"
      "or rax, qword ptr [r10]|"
      "or rax, qword ptr [r10 + 8]|"
      "je 0x38be2f0")
assert d[0x38be2f0].mnemonic == "lea" and rip(d[0x38be2f0]) == row
check(d, 0x38be2f7, "mov qword ptr [rsp + 8], rax")
check(d, 0x38be455,
      "mov rbx, qword ptr [rsp + 0x10]|"
      "lea rdi, [rbx + 8]|"
      "mov rsi, qword ptr [rsp + 0x20]|"
      "mov rdx, qword ptr [rsp + 0x28]|"
      "mov rcx, qword ptr [rsp + 0x30]|"
      "mov r8, qword ptr [rsp + 0x38]|"
      "mov rax, qword ptr [rsp + 8]|"
      "call qword ptr [rax + 0x18]|"
      "mov eax, 1|"
      "mov qword ptr [rbx], rax")
print(f"key={key.hex()} lea@38be2f0={row:x} call@38be477 RELATIVE[{row+24:x}]={start:x}")

windows = json.loads(Path("research/byte-windows/fp-evm.json").read_text())["windows"]
w, = [x for x in windows if x["start"] == start]
# Hold out the original eleven fields, even though later builds placed them.
for i, packet in enumerate(("RE-011-node115-agy-evm-relocation-fields", "RE-011-i3918-evm-relocations-wave2")):
    source = w["source"]
    assert source["path"] == f"research/work-items/{packet}/placed.bin"
    off = source["offset"]
    placed = Path(source["path"]).read_bytes()[off:off + source["length"]]
    assert len(placed) == len(body) and sha(placed) == source["body_sha256"]
    if i == 0:
        assert placed == body and w["target_body_sha256"] == sha(body)
    old = w["prior_candidate"]
    assert all(w[k] == old[k] for k in ("id", "start", "end", "target", "target_body_sha256"))
    w = old
assert w["source"]["path"] == "research/work-items/RE-011-node115-evm-identity-batch-1/body.bin"
s = w["source"]
raw = Path(s["path"]).read_bytes()[s["offset"]:s["offset"]+s["length"]]
assert len(raw) == len(body) == w["end"] - start
assert sha(raw) == s["body_sha256"] and sha(body) == w["target_body_sha256"]
print("source", sha(raw))
print("target", sha(body))
diff = {i for i, (a,b) in enumerate(zip(raw, body)) if a != b}
code = decode(body, start)
fields = [i.address - start + i.size - 4 for i in code.values()
          if i.disp_size == 4 and "rip" in i.op_str or i.mnemonic == "call" and i.imm_size == 4]
assert len(fields) == 11 and diff == {f+j for f in fields for j in range(4)}
print("raw_equal", len(body)-len(diff), "of", len(body), "differing_disp32", *map(hex, fields))

def word_path(ins):
    check(ins, 0x38e3b9a,
          "mov r15, rdi|"
          "mov rax, qword ptr [rsi + 0x30]|"
          "mov rbp, qword ptr [rax + 0x28]|"
          "mov edi, 0x20")
    check(ins, 0x38e3bb0, "test rax, rax|je 0x38e3cb0|mov rbx, rax|mov edi, 0x20")
    check(ins, 0x38e3bc7,
          "test rax, rax|"
          "je 0x38e3cc0|"
          "add r14, r13|"
          "bswap rbp|"
          "mov qword ptr [rax], 0x20|"
          "xorps xmm0, xmm0|"
          "movups xmmword ptr [rbx], xmm0|"
          "mov qword ptr [rbx + 0x10], 0|"
          "mov qword ptr [rbx + 0x18], rbp|"
          "mov esi, 0x20|"
          "mov rdi, rax|"
          "xor edx, edx")
    check(ins, 0x38e3c1c, "mov qword ptr [rsp + 0x10], rbx|mov qword ptr [rsp + 0x18], 0x20")
    check(ins, 0x38e3c3b, "cmp r14, r12|jbe 0x38e3c68")
    check(ins, 0x38e3c68,
          "mov rax, qword ptr [rsp + 8]|"
          "mov rcx, qword ptr [rsp + 0x10]|"
          "mov rdx, qword ptr [rsp + 0x18]|"
          "mov rdi, r15|"
          "mov qword ptr [r15 + 0x10], rdx|"
          "mov rdx, qword ptr [rsp + 0x20]|"
          "mov qword ptr [r15 + 0x18], rdx|"
          "mov qword ptr [r15], rax|"
          "mov qword ptr [r15 + 8], rcx|"
          "mov qword ptr [r15 + 0x20], r14")

word_path(code)
check(code, 0x38e3cb0, "mov edi, 1|mov esi, 0x20")
check(code, 0x38e3cc0, "mov edi, 8|mov esi, 0x20")
assert rip(code[0x38e3cba]) == rip(code[0x38e3cca]) == 0x64df498
print("null paths (edi,esi)=(1,32),(8,32) slot=64df498")
for va, dest in [(0x38e3baa,0x6355830),(0x38e3bc1,0x6355830),(0x38e3bf9,0x635de30)]:
    assert code[va].mnemonic == "call" and rela[rip(code[va])] == dest
    print(f"{va:x} slot={rip(code[va]):x} dest={dest:x}")
for va in (0x38e3bd3,0x38e3bd6,0x38e3be0,0x38e3be3,0x38e3beb,0x38e3bf4,0x38e3c1c,0x38e3c8a):
    i = code[va]
    print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
for va, change in [(0x38e3bed,3), (0x38e3bee,1), (0x38e3c8d,0x10)]:
    bad = bytearray(body)
    bad[va-start] ^= change
    mutated = decode(bytes(bad), start)
    try:
        word_path(mutated)
    except AssertionError as err:
        print("rejected", hex(va), *err.args[0][:3])
    else:
        raise AssertionError("mutation survived")

# Build only the actual vendored encoder and dependencies, using its parent's lock.
root = Path("src/node115-l1-block-number-precompile")
vendor = root / "vendor"
packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
for name in ["derive_more", "derive_more-impl"]:
    pkg, = [p for p in packages if p["name"] == name]
    assert pkg["version"] == "2.1.1" and "source" not in pkg
    manifest = vendor / (name + "-2.1.1") / "Cargo.toml"
    print(name, pkg["version"], sha(manifest.read_bytes()))
assert "pub use derive_more_impl::IndexMut;" in (vendor / "derive_more-2.1.1/src/lib.rs").read_text()
assert "#casted_trait::index_mut(&mut #member, idx)" in (
    vendor / "derive_more-impl-2.1.1/src/index_mut.rs").read_text()
fixed = (vendor / "alloy-primitives-1.7.3/src/bits/fixed.rs").read_text()
assert re.search(r"#\[derive\([^)]*Index, IndexMut, IntoIterator,", fixed)
assert "use derive_more::{Deref, DerefMut, From, Index, IndexMut, IntoIterator};" in fixed
sol = vendor / "alloy-sol-types-1.7.3/src/abi"
encoder = (sol / "encoder.rs").read_text()
assert "buf: Vec::with_capacity(size)" in encoder
assert "suffix_offset: Vec::with_capacity(4)" in encoder
assert "self.suffix_offset.push(words * 32)" in encoder
assert "enc.push_offset(0 $( + $ty.head_words() )+)" in (sol / "token.rs").read_text()
assert "self.block.l1_block_number.abi_encode().into()" in (root / "lib.rs").read_text()
scratch = Path("work/local23-derive-more").absolute()
scratch.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, CARGO_HOME=str(scratch / "home"),
           CARGO_TARGET_DIR=str(scratch / "build"), TMPDIR=str(scratch))
subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "-j1",
                "--manifest-path", str(root / "Cargo.toml"), "-p", "alloy-sol-types",
                "--", "--emit=mir,link"], env=env, check=True, stdout=subprocess.DEVNULL)
deps = scratch / "build/debug/deps"
mir, = deps.glob("alloy_sol_types-*.mir")
functions = re.findall(r"^fn [^\n]*::tokenize_uint\(_1: u64\).*?^}", mir.read_text(), re.M | re.S)
token, = [fn for fn in functions if "IntBitCount<64>" in fn]
trait = "<alloy_primitives::FixedBytes<32> as IndexMut<core::ops::RangeFrom<usize>>>::index_mut"
assert token.index("::ZERO") < token.index("::WORD_MSB") < token.index(trait)
assert token.index(trait) < token.index("::to_be_bytes") < token.index("::SKIP_BYTES") < token.index("::copy_from_slice")
print("MIR IntBitCount<64>::tokenize_uint", trait)

exe = scratch / "probe"
args = ["rustc", "+1.95.0", "--edition=2021", str(Path(__file__).with_name("probe.rs")),
        "-o", str(exe), "-L", f"dependency={deps}"]
for crate in ["alloy_primitives", "alloy_sol_types"]:
    rlib, = deps.glob(f"lib{crate}-*.rlib")
    args.extend(["--extern", f"{crate}={rlib}"])
subprocess.run(args, env=env, check=True)
words = subprocess.check_output([exe], env=env, text=True).splitlines()
values = [0, 2**64 - 1, 0x0102030405060708] + [1 << i for i in range(64)]
# The three checked RBX stores write zero, zero, then the swapped u64.
stores = [code[a].operands[0] for a in (0x38e3be0, 0x38e3be3, 0x38e3beb)]
assert [(op.mem.disp, op.size) for op in stores] == [(0,16), (16,8), (24,8)]
for n, word in zip(values, words, strict=True):
    expected = bytearray([0xa5] * 32)
    for op, data in zip(stores, [bytes(16), bytes(8), n.to_bytes(8, "little")[::-1]]):
        expected[op.mem.disp:op.mem.disp+op.size] = data
    assert expected.hex() == word
print("native alloc(size,align)=A(32,1),B(32,8) free=B Bytes.ptr=A")
print("words", len(words), "of", len(values), "sample", words[2])
print("PASS")
