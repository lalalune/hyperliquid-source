"""Static sender CFG and compiled Rust comparison. Run from the repository root."""
import hashlib
import itertools
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
print("RE-012 #3911 node #115", digest)
print("capstone", cs.__version__, "pyelftools", elftools.__version__)
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
lo, hi = 0x2b7afc0, 0x2b7b134
slots = {0x64e1358: 0x5ce94c0, 0x64dfdc8: 0x5ce8da0, 0x64dfdb8: 0x5ce86d0}
with target.open("rb") as f:
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"

    def read(section, va, size):
        s = elf.get_section_by_name(section)
        offset = va - s["sh_addr"]
        assert 0 <= offset <= s["sh_size"] - size
        f.seek(s["sh_offset"] + offset)
        return f.read(size)

    # .eh_frame uses signed pcrel sdata4 for this CIE.
    record = 0x1186074
    length, back, delta, size = struct.unpack("<IIiI", read(".eh_frame", record, 16))
    cie = record + 4 - back
    start = record + 8 + delta
    assert (length, cie, start, size) == (48, 0x103d604, 0x2b7a290, 4755)
    cie_bytes = read(".eh_frame", cie, 28)
    assert cie_bytes[8:14] == b"\x01zPLR\x00" and cie_bytes[24] == 0x1b
    print("FDE", hex(record), hex(start), hex(start + size), "CIE", cie_bytes.hex())
    body = read(".text", start, size)
    relocs = [(slot, info, addend) for slot, info, addend in
              struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
              if slot in slots]
    assert sorted(relocs) == sorted((s, 8, dest) for s, dest in slots.items())
    for slot, _, dest in relocs:
        print("RELATIVE", hex(slot), "->", hex(dest))

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {i.address: i for i in md.disasm(body, start)}
assert sum(i.size for i in ins.values()) == size and lo in ins and hi in ins
print("sender", len(ins), "instructions", hashlib.sha256(body).hexdigest())
for pc, i in ins.items():
    if lo <= pc < hi:
        print(f"{pc:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}".rstrip())
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in ins

def edge(pc, zero):
    i = ins[pc]
    assert i.mnemonic in ("je", "jne")
    return i.operands[0].imm if zero == (i.mnemonic == "je") else pc + i.size

def call(pc):
    i = ins[pc]
    assert i.mnemonic == "call"
    op = i.operands[0]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    assert op.mem.base == cs.x86.X86_REG_RIP
    return slots[pc + i.size + op.mem.disp]

assert call(0x2b7afda) == 0x5cdfc90 and call(0x2b7b042) == 0x2a026d0
assert call(0x2b7b086) == 0x5ce94c0 and call(0x2b7b129) == 0x2abc7e0
assert edge(0x2b7b0ab, True) == 0x2b7b0b1 and edge(0x2b7b0c3, False) == 0x2b7a6f0
assert ins[0x2b7b111].operands[0].imm == 0x2b7b122
window = body[lo-start:hi-start]
assert hashlib.sha256(window).hexdigest() == "415b4734ccd3700f89afdc23b2a8e716793caa0a9ae92f7608e884150d329d3c"

# Static branch table. Rows select prior advance exits by concrete inputs.
rows = [(0, 2, 0, 0), (4, 1, 3, 0), (4, 0, 0, 0), (4, 2, 0, 1),
        (4, 0, 4, None), (4, 0, 5, None)]
def expected(flag, poll, variant, count):
    if flag is None:
        return "-"
    entry = edge(0x2b7b075, flag == 1)
    if entry == 0x2b7b077:
        entry = edge(0x2b7b08e, poll & 255 == 0)
        if entry == 0x2b7b090:
            return "S"
    assert entry == 0x2b7b0f2
    dec = edge(0x2b7b100, variant == 0)
    branch = {0x2b7b102: 0x2b7b109, 0x2b7b113: 0x2b7b11a}[dec]
    after = (count - 1) % (1 << 64)
    dest = edge(branch, after == 0)
    helper = 0 if dest == 0x2b7b122 else call(dest)
    next_pc = edge(0x2b7b132, flag & 1 == 0)
    name = {0x2b7b134: "PendingFallback", 0x2b7b18d: "WriteFinished"}[next_pc]
    return f"{1 + 2*flag} {after} {helper:x} {name}"

cases = list(itertools.product(rows, [0, 1, 2, 128, 256, 511], [0, 1, 2, 255],
                               [0, 1, 2, 2**64-1]))
def oracle():
    return [expected(row[3], p, v, c) for row, p, v, c in cases]

answers = oracle()
pc = 0x2b7b08e
original = ins[pc]
assert original.bytes.hex() == "7462"
ins[pc] = next(md.disasm(bytes.fromhex("7562"), pc))
changed = sum(a != b for a, b in zip(answers, oracle()))
assert changed == 96
print("corrupt local JE->JNE at", hex(pc), "changed rows", changed)
ins[pc] = original

base = Path("src/node115-write-progress/src/lib.rs")
assert hashlib.sha256(base.read_bytes()).hexdigest() == "655b5129a7e5c4f7e3015d4bc009e5c9798f568f23425dcd266ab145fae26dfc"
source = Path("src/node115-write-progress/exit/src/lib.rs").read_text()
print("Rust source sha256", hashlib.sha256(source.encode()).hexdigest())
inputs = "".join(f"{n} {s} {x} {p} {v} {c}\n" for (n,s,x,_),p,v,c in cases)
driver = r"""
use node115_write_progress::advance;
use progress::*;
fn main() {
    for line in std::io::stdin().lines() {
        let a: Vec<u64> = line.unwrap().split_whitespace().map(|s| s.parse().unwrap()).collect();
        match write_exit(&advance(8,a[0],a[1],a[2]),a[3],a[4] as u8,a[5]) {
            None => println!("-"),
            Some(WriteExit::Suspend) => println!("S"),
            Some(WriteExit::Release {tag,count_after,zero_helper,next}) =>
                println!("{tag} {count_after} {:x} {next:?}", zero_helper.unwrap_or(0)),
        }
    }
}
"""
with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = Path(tmp) / "probe"
    dep = Path(tmp) / "libnode115_write_progress.rlib"
    subprocess.run(rust + ["--edition=2024", "-O", "--crate-name=node115_write_progress",
                           "--crate-type=rlib", "-o", dep, base], check=True)
    rust += ["--extern", f"node115_write_progress={dep}", "-L", tmp]
    for mutant in (False, True):
        code = source.replace("poll_result as u8 != 0", "poll_result != 0") if mutant else source
        lib = Path(tmp) / "libprogress.rlib"
        subprocess.run(rust + ["--edition=2024", "-O", "--crate-name=progress",
                               "--crate-type=rlib", "-o", lib, "-"],
                       input=code, text=True, check=True)
        subprocess.run(rust + ["--edition=2024", "-O", "--extern", f"progress={lib}",
                               "-o", exe, "-"], input=driver, text=True, check=True)
        got = subprocess.check_output([exe], input=inputs, text=True).splitlines()
        assert len(got) == len(answers)
        bad = [i for i, pair in enumerate(zip(answers, got)) if pair[0] != pair[1]]
        print("compiled mutant", mutant, "rows", len(got), "mismatches", len(bad))
        if bad:
            k = bad[0]
            print("witness", inputs.splitlines()[k], "expected", answers[k], "got", got[k])
        assert len(bad) == (16 if mutant else 0)
