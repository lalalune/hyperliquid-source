"""Run from checkout root. Only source-built Rust executes."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
binary = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def read(section, va, size):
    offset = va - section["sh_addr"]
    assert 0 <= offset <= section["sh_size"] - size
    section.stream.seek(section["sh_offset"] + offset)
    return section.stream.read(size)


def decode(data, va):
    ins = list(decoder.disasm(data, va))
    assert sum(i.size for i in ins) == len(data)
    return ins


def slot(i):
    return i.address + i.size + i.disp


def show(i):
    print(f"{i.address:x} {i.bytes.hex():16} {i.mnemonic} {i.op_str}".rstrip())


print("RE-009 #3923 python", sys.version.split()[0], "capstone", cs.__version__,
      "pyelftools", elftools.__version__)
with binary.open("rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == digest
    print(binary, digest)
    f.seek(0)
    elf = ELFFile(f)
    eh = elf.get_section_by_name(".eh_frame")
    text = elf.get_section_by_name(".text")
    cie = 0xca6ed8
    # zR, DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    assert read(eh, cie + 4, 13) == bytes.fromhex("00000000017a5200017810011b")
    for va, start, end in [(0xcbd568, 0x160bee0, 0x160bf68),
                           (0xfe3804, 0x5cadd50, 0x5cae3da)]:
        back, delta, size = struct.unpack("<IiI", read(eh, va + 4, 12))
        assert va + 4 - back == cie and va + 8 + delta == start and start + size == end
        print(f"FDE {va:x} [{start:x},{end:x})")
        body = decode(read(text, start, size), start)
        if start == 0x160bee0:
            selector = {i.address: i for i in body}
        else:
            tail = [i for i in body if i.address >= 0x5cae39b]
    assert tail[0].address == 0x5cae39b
    reloc = {addr: (info, addend) for addr, info, addend in
             struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if addr in (0x64dfa60, 0x64dfa68)}
    assert reloc == {0x64dfa60: (8, 0x6500098), 0x64dfa68: (8, 0x5cadd50)}
    bss = elf.get_section_by_name(".bss")
    assert bss["sh_type"] == "SHT_NOBITS"
    assert bss["sh_addr"] <= 0x6500098 <= bss["sh_addr"] + bss["sh_size"] - 24
    print("RELATIVE 64dfa60 -> 6500098 (.bss), 64dfa68 -> 5cadd50")
    load = selector[0x160bee1]
    assert load.op_str.startswith("rbx, qword ptr [rip +") and load.mnemonic == "mov"
    assert slot(load) == slot(tail[2]) == 0x64dfa60
    show(load)
    for branch in [0x160beee, 0x160befd, 0x160bf0f, 0x160bf1e]:
        jump = selector[branch]
        assert jump.mnemonic == "je"
        call = selector[jump.operands[0].imm]
        assert call.mnemonic == "call" and call.op_str.startswith("qword ptr [rip +")
        assert slot(call) == 0x64dfa68
        show(jump)
        show(call)
    for i in tail:
        show(i)


def counts(block):
    # Pin the ordered data flow, leaving the two immediates for differential tests.
    ops = [f"{i.mnemonic} {i.op_str}".strip() for i in block]
    assert ops[5].startswith("shld rax, r13, ") and ops[9].startswith("shr rax, ")
    ops[5], ops[9] = "double", "single"
    assert ops == [
        "mov rax, r13", "or rax, rdi", "mov rcx, qword ptr [rip + 0x8316b8]",
        "mov qword ptr [rcx], rax", "mov rax, rdx", "double", "or rax, rdi",
        "mov qword ptr [rcx + 8], rax", "mov rax, rdx", "single", "or rax, rdi",
        "mov qword ptr [rcx + 0x10], rax", "mov rax, r13", "add rsp, 0x48",
        "pop rbx", "pop r12", "pop r13", "pop r14", "pop r15", "pop rbp", "ret"]
    return block[5].operands[-1].imm, block[9].operands[-1].imm


mask = (1 << 64) - 1
cases = [(0, 0, 0), (mask, mask, mask), (1 << 19, 1 << 25, 0xdead)]
cases += [tuple(1 << bit if j == k else 0 for j in range(3))
          for k in range(3) for bit in range(64)]


def expected(case, shifts):
    a, b, c = case
    left, right = shifts
    # High half of a shifted 128-bit concatenation, then the independent SHR.
    high = ((((c << 64) | a) << left) >> 64) & mask
    return a, a | b, high | b, (c >> right) | b


out = Path("work/part03")
crate = "node115_abci_checkpoint_replay_fixture"
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j2",
                "--manifest-path", "src/node115-abci-checkpoint-replay-fixture/Cargo.toml",
                "--target-dir", out], check=True)
probe = out / "probe"
source = f"use {crate}::RootSelectorCell;\n" + """
fn main() {
    let mut cell = RootSelectorCell::default();
    for line in std::io::stdin().lines() {
        let v: Vec<u64> = line.unwrap().split_whitespace().map(|s| s.parse().unwrap()).collect();
        let ret = cell.write_fallback(v[0], v[1], v[2]);
        let [x,y,z] = cell.words;
        println!("{ret} {x} {y} {z}");
    }
}
"""
subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-", "--extern",
                f"{crate}={out}/debug/lib{crate}.rlib", "-L", f"dependency={out}/debug/deps",
                "-o", probe], input=source, text=True, check=True)
inputs = "".join(f"{a} {b} {c}\n" for a, b, c in cases)
rows = subprocess.check_output([probe], input=inputs, text=True).splitlines()
actual = [tuple(map(int, row.split())) for row in rows]
shifts = counts(tail)
assert shifts == (1, 62)
assert actual == [expected(case, shifts) for case in cases]
print("Rust matches", len(actual), "vectors, return and three stores. Mixed case:", rows[2])
for index in (5, 9):
    data = bytearray().join(i.bytes for i in tail)
    offset = tail[index].address + tail[index].size - 1 - tail[0].address
    data[offset] += 1
    changed = counts(decode(bytes(data), tail[0].address))
    failures = sum(row != expected(case, changed) for case, row in zip(cases, actual))
    assert failures > 0
    print(f"corrupt immediate at {tail[0].address + offset:x}: {changed}, {failures} mismatches")
