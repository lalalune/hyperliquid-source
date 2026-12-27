"""Static node inspection and differential tests of independently built Rust."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

EXPECTED_OFFLINE_LOG_SHA256 = 'b8a384d7fa6c0958477634c1cd94e780242a32cdd73f995c5157393c70e885b6'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise RuntimeError("run without -O")

sha = lambda b: hashlib.sha256(b).hexdigest()
data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
src = Path("src/revm-precompile/src/lib.rs")
assert sha(src.read_bytes()) == "5936843fc63e4c484b0275bf09dd10f4dd3278ec337310d0598ea6eab342c881"
print("node115", sha(data), "lib.rs", sha(src.read_bytes()))
print("capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(data))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, n):
    off, = elf.address_offsets(va, n)
    return data[off:off+n]


def decode(body, va):
    ins = {i.address: i for i in md.disasm(body, va)}
    assert sum(i.size for i in ins.values()) == len(body)
    return ins


def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


ends = {0x46a0eb0: 0x46a0fa1, 0x2a6ab20: 0x2a6b79d, 0x2a6c360: 0x2a6c4bf,
        0x5c3b440: 0x5c3b52d, 0x5be6a80: 0x5be6d5c}
fdes = eh_frame_records(data)[1]
code = {}
for start, end in ends.items():
    assert [r["end"] for r in fdes if r["start"] == start] == [end]
    body = read(start, end-start)
    print("FDE", hex(start), hex(end), sha(body))
    ins = decode(body, start)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    code.update(ins)

linked = Path("research/work-items/RE-002-node115-thinlto-external-slots-link/linked-code.bin")
candidate = linked.read_bytes()[409156:409156+732]
target = read(0x5be6a80, 732)
assert sha(candidate) == "46f13e844927e9a890c9252b72492b9c234d319bcc0de0509fe106229dc8f151"
assert sha(target) == "0fec8879be7329b53d3d9375412820c8e5f0e1813b665f4c185f66a8b7d25d97"
diff = [k for k, (a, b) in enumerate(zip(candidate, target)) if a != b]
assert diff == [67, 68, 69] and rip(code[0x5be6ac0]) == 0x64bfa00
print("converter source", sha(candidate), "raw differences", diff,
      "PC32", candidate[67:71].hex(), target[67:71].hex())

rela = elf.get_section_by_name(".rela.dyn")
slots = {0x64e7138: 0x46a0eb0, 0x64c0588: 0x5c3b440, 0x64e7150: 0x5be6a80,
         0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df508: "memcpy"}
found = {}
for va, info, add in struct.iter_unpack("<QQq", rela.data()):
    if va in slots:
        assert va not in found
        if info == 8:
            found[va] = add
        else:
            assert info & 0xffffffff == 6 and add == 0
            found[va] = elf.get_section(rela["sh_link"]).get_symbol(info >> 32).name
assert found == slots
for va, dest in slots.items():
    print(hex(va), "RELATIVE " + hex(dest) if isinstance(dest, int) else "GLOB_DAT " + dest)
for site, slot in [(0x2a6ab70, 0x64e7138), (0x2a6b697, 0x64e7150),
                   (0x5c3b495, 0x64df480), (0x5c3b4ac, 0x64df508), (0x5c3b527, 0x64df498)]:
    assert code[site].mnemonic == "call" and rip(code[site]) == slot
key = read(0x64c0570+32, 20)
assert key == bytes(19) + b"\x04"
selector = [i for a, i in code.items() if 0x46a0eb0 <= a < 0x46a0fa1]
keys = [i.operands[1].imm >> 24 for i in selector if i.mnemonic == "xor" and i.op_str.startswith("rax,")]
assert keys == [1, 5, 6, 7, 8, 9, 10] and key[-1] not in keys
print("selector", keys, "ordinary descriptor", key.hex())


def check_bridge(ins):
    for a, expected in {
        0x2a6ac55: "call 0x2a6c360", 0x2a6ac82: "jmp 0x2a6ad99",
        0x2a6ad99: "mov rcx, qword ptr [r14 + 0x80]",
        0x2a6ada0: "mov r8, qword ptr [r14 + 0x88]",
        0x2a6adac: "call qword ptr [rax + 0x18]",
        0x5c3b468: "jbe 0x5c3b480", 0x5c3b48f: "mov rbp, r8",
        0x5c3b4d9: "mov r8, rbp", 0x5c3b509: "mov qword ptr [rdi + 0x50], r8",
        0x2a6ae96: "mov rcx, qword ptr [rsp + 0x90]",
        0x2a6ae9e: "mov qword ptr [rsp + 0x150], rcx",
        0x2a6aedf: "jae 0x2a6b62e", 0x2a6aeec: "je 0x2a6b62e",
        0x2a6b62e: "mov rax, qword ptr [rsp + 0x150]",
        0x2a6b636: "mov qword ptr [rsp + 0x90], rax",
        0x5be6b00: "movdqu xmm1, xmmword ptr [r14 + 0x48]",
        0x5be6b06: "pshufd xmm1, xmm1, 0x4e",
        0x5be6b67: "movups xmmword ptr [rbx + 0x40], xmm0",
        0x5be6bcf: "sub rdx, qword ptr [r14 + 0x38]",
        0x5be6cc7: "movups xmmword ptr [rbx + 0x40], xmm3",
    }.items():
        assert ins[a].mnemonic + " " + ins[a].op_str == expected, hex(a)


check_bridge(code)
for a in (0x5c3b509, 0x2a6ada0, 0x5be6b06):
    bad = bytearray(code[a].bytes)
    bad[-1] ^= 8
    try:
        check_bridge(code | decode(bytes(bad), a))
    except AssertionError as exc:
        assert str(exc) == hex(a)
        print("rejected", hex(a), bad.hex())
    else:
        raise AssertionError("accepted corruption")

for lo, hi in [(0x2a6ab64, 0x2a6ab7b), (0x2a6ac4e, 0x2a6ac87), (0x2a6c383, 0x2a6c3b6),
               (0x2a6ad99, 0x2a6adc6), (0x5c3b44b, 0x5c3b492), (0x5c3b495, 0x5c3b4b2),
               (0x5c3b4c1, 0x5c3b50d), (0x2a6ae96, 0x2a6aea6), (0x2a6aed8, 0x2a6aef2),
               (0x2a6b62e, 0x2a6b63e), (0x2a6b688, 0x2a6b69d), (0x5be6a91, 0x5be6ab2),
               (0x5be6afb, 0x5be6b3d), (0x5be6b5d, 0x5be6b9f), (0x5be6bcf, 0x5be6bd9),
               (0x5be6c9a, 0x5be6cf9)]:
    while lo < hi:
        i = code[lo]
        print(f"{lo:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        lo += i.size

# Decode the two reachable callback tags, the router shortcuts and the
# converter's conditional moves. Arithmetic here is on unsigned ELF words.
mask = (1 << 64) - 1


def imm(a):
    op = code[a].operands[-1]
    assert op.type == cs.CS_OP_IMM
    return op.imm & mask


fail = imm(0x5c3b44b)
ok = fail + imm(0x5c3b4e7)
base = imm(0x2a6ac64)
assert ok == base + code[0x2a6aed8].disp and fail == base + code[0x2a6aee5].disp
bias = imm(0x5be6a91)
assert fail == bias + code[0x5be6b29].disp
assert fail <= bias + code[0x5be6aa2].disp < ok and (ok + bias) & mask == 0
out_of_gas, success = imm(0x5be6b30), imm(0x5be6c9d)
print("callback => interpreter", hex(fail), hex(out_of_gas), hex(ok), hex(success))
assert code[0x5c3b45d].op_str == "r13, [rax + rax*2]"
assert code[0x5c3b465].op_str == "r13, rcx"
cases = []
for n in [0, 1, 31, 32, 33, 63, 64, 65, 255, 256, 257, 4097]:
    words = (n + code[0x5c3b455].disp) >> imm(0x5c3b459)
    cost = words * (1 + code[0x5c3b45d].operands[1].mem.scale) + imm(0x5c3b461)
    for limit in [0, cost-1, cost, cost+1, mask]:
        for reservoir in [0, 0x123456789abcdef, mask]:
            passed = cost <= limit
            cases.append((n, limit, reservoir, success if passed else out_of_gas,
                          limit-cost if passed else 0, n if passed else 0))

driver = r"""
use revm_precompile::{Precompiles, PrecompileSpecId::*, hyperevm_scaled_divisor, identity_run};
use std::io::{self, BufRead};
fn main() {
    let key = KEY;
    assert_eq!(hyperevm_scaled_divisor(&key), None);
    let sets = [Homestead, Byzantium, Istanbul, Berlin, Cancun, Prague, Osaka].map(Precompiles::new);
    for line in io::stdin().lock().lines() {
        let args: Vec<u64> = line.unwrap().split_whitespace().map(|s| s.parse().unwrap()).collect();
        let [n, limit, reservoir, status, left, size] = args[..] else { panic!() };
        let data: Vec<_> = (0..n).map(|i| i.wrapping_mul(37) as u8).collect();
        for set in &sets {
            let frame = set.run_identity_frame(&key, &data, limit, reservoir).unwrap();
            assert_eq!((frame.status as u64, frame.gas_remaining, frame.reservoir),
                       (status, left, reservoir));
            assert_eq!(frame.bytes, &data[..size as usize]);
            let legacy = identity_run(&data, limit);
            assert_eq!(legacy.is_ok(), status == SUCCESS);
            match legacy {
                Ok(o) => assert_eq!((o.gas_used, o.bytes), (limit-left, frame.bytes)),
                Err(e) => assert_eq!(e, revm_precompile::PrecompileError::OutOfGas),
            }
        }
    }
}
"""
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
rust += ["--edition=2024", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=1"]
with tempfile.TemporaryDirectory(dir="work") as tmp:
    d = Path(tmp)
    subprocess.run(rust + ["--crate-type=lib", "--crate-name", "revm_precompile",
                           "--emit=obj,link", "--out-dir", d, src], check=True)
    obj = ELFFile(io.BytesIO((d / "revm_precompile.o").read_bytes()))
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and "run_identity_frame" in s.name]
    section = obj.get_section(sym["st_shndx"])
    raw = section.data()
    assert len(raw) == sym["st_size"]
    print("run_identity_frame", len(raw), sha(raw), raw.hex())
    rel = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        name = symbols.get_symbol(r["r_info_sym"]).name
        helper, = [h for h in ("memcmp", "memcpy", "___rust_alloc", "handle_error",
                               "___rust_no_alloc_shim_is_unstable_v2") if name.endswith(h)]
        assert r["r_info_type"] == 9
        print("GOTPCREL", r["r_offset"], helper, r["r_addend"])
    subprocess.run(rust + ["--extern", f"revm_precompile={d}/librevm_precompile.rlib",
                           "-", "-o", d / "test"], text=True, check=True,
                   input=driver.replace("KEY", str(list(key))).replace("SUCCESS", str(success)))
    vectors = "".join(" ".join(map(str, row)) + "\n" for row in cases)
    subprocess.run([d / "test"], input=vectors, text=True, check=True)
    print("PASS", len(cases), "vectors", sha(vectors.encode()), "x 7 registries")
