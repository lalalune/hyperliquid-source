"""Static ELF checks plus a differential run of the independent Rust crate."""
import hashlib
import io
from pathlib import Path
import subprocess
import tempfile

import blake3
import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
digest = lambda data: hashlib.sha256(data).hexdigest()
raw = Path("artifacts/node/115/hl-node").read_bytes()
if digest(raw) != SHA or not __debug__:
    raise ValueError("wrong node or assertions disabled")
print("RE-009 #3923 node #115", SHA)
print("capstone", cs.__version__, "pyelftools", elftools.__version__, "blake3", blake3.__version__)
elf = ELFFile(io.BytesIO(raw))
d = elf.get_dwarf_info(relocate_dwarf_sections=False)
e = d.eh_frame_sec
frames = CallFrameInfo(e.stream, e.size, e.address, d.structs, for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for fde, start, size in [(0x11efe74, 0x36c6100, 398), (0xcbd2a4, 0x1609f60, 402),
                         (0xcbd25c, 0x1609e70, 231)]:
    h = frames._parse_entry_at(fde - e.address).header
    assert (h.initial_location, h.address_range) == (start, size)
    off, = elf.address_offsets(start, size)
    body = raw[off:off + size]
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size
    branches = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins for i in branches)
    print(f"FDE {fde:x} VA {start:x} file {off:x} bytes {size} branches {len(branches)}", digest(body))
    code.update(ins)

slots = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
         if r['r_info_type'] == 8}
for site, slot, dest in [(0x36c61d5, 0x64df510, 0x160b3a0), (0x36c6219, 0x64e1978, 0x1609f60),
                         (0x1609ea7, 0x64e1970, 0x160bdc0), (0x160a051, 0x64e1970, 0x160bdc0)]:
    i = code[site]
    assert i.mnemonic == 'call' and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    assert site + i.size + i.disp == slot and slots[slot] == dest
    print(f"{site:x} {i.bytes.hex()} call [rip+{i.disp:#x}] via {slot:x} -> {dest:x}")


def check(i, expected):
    actual = i.mnemonic + " " + i.op_str
    if actual != expected:
        raise ValueError(f"{i.address:x} {i.bytes.hex()} {actual} expected {expected}")
    print(f"{i.address:x} {i.bytes.hex()} {actual}")


rollover = "cmp al, 0x40"
for site, expected in {
    0x36c61fd: "call 0x160ab60", 0x36c6202: "mov byte ptr [rsp + 0x78], 0",
    0x36c6214: "mov edx, 0x800", 0x1609f78: "test rdx, rdx", 0x1609f7b: "je 0x160a0c9",
    0x1609f87: "cmp byte ptr [rdi + 0x70], 0", 0x1609f8b: "je 0x1609f9f",
    0x1609f95: "call 0x1609e70", 0x1609fa2: "shr rax, 6",
    0x160a09a: "add rax, qword ptr [rbx + 0x60]", 0x160a09e: "jb 0x160a0e5",
    0x160a0a0: "mov qword ptr [rbx + 0x60], rax", 0x160a0a4: "and r14d, 0x3f",
    0x160a0c4: "call 0x1609e70", 0x1609e8b: "mov r9, qword ptr [rdi + 0x60]",
    0x1609e93: "or al, 8", 0x1609ead: "movzx edi, byte ptr [r14 + 0x70]",
    0x1609eb8: "mov r15d, 0x40", 0x1609ebe: "sub r15, rdi",
    0x1609ed0: "cmp r15, r13", 0x1609ed3: "cmovae r15, r13",
    0x1609ee8: "add al, r15b", 0x1609eed: "mov byte ptr [r14 + 0x70], al",
    0x1609ef1: rollover, 0x1609ef3: "jne 0x1609f0b", 0x1609ef9: "cmp rax, -1",
    0x1609efd: "je 0x1609f4a", 0x1609eff: "inc rax",
    0x1609f02: "mov qword ptr [r14 + 0x60], rax", 0x1609f06: "mov byte ptr [r14 + 0x70], 0",
}.items():
    check(code[site], expected)
bad = code[0x1609ef1].bytes.copy()
bad[-1] = 63
try:
    check(next(md.disasm(bytes(bad), 0x1609ef1)), rollover)
except ValueError as err:
    print("rejected corrupt instruction", err)
else:
    raise AssertionError("corrupt threshold accepted")

# Compile only project Rust. Compare every output byte, including the LtHash tail.
fixture = """
use node115_abci_blake3::Blake3Hasher;
use std::io::{self, Write};
fn main() {
    let mut stdout = io::stdout().lock();
    for n in [0usize, 63, 64, 65, 1023, 1024, 1025, 2049] {
        let input: Vec<_> = (0..n).map(|i| (i % 251) as u8).collect();
        let mut h = Blake3Hasher::new();
        h.update(&input);
        let mut r = h.finalize_xof();
        for len in [0, 1, 62, 0, 1, 64, 65, 191, 1664] {
            let mut out = vec![0; len];
            r.fill(&mut out);
            stdout.write_all(&out).unwrap();
        }
    }
}
"""
rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
print(subprocess.check_output(rust[:2] + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    lib = root / "libnode115_abci_blake3.rlib"
    exe = root / "probe"
    subprocess.run(rust + ["--crate-type=rlib", "--crate-name=node115_abci_blake3",
                           "src/node115-abci-blake3/src/lib.rs", "-o", lib], check=True)
    subprocess.run(rust + ["--extern", f"node115_abci_blake3={lib}", "-", "-o", exe],
                   input=fixture, text=True, check=True)
    actual = subprocess.check_output([exe])
    restart = fixture.replace("let mut r = h.finalize_xof();", "").replace(
        "r.fill(&mut out);", "h.finalize_xof_into(&mut out);")
    subprocess.run(rust + ["--extern", f"node115_abci_blake3={lib}", "-", "-o", exe],
                   input=restart, text=True, check=True)
    restarted = subprocess.check_output([exe])
expected = b''.join(blake3.blake3(bytes(i % 251 for i in range(n))).digest(length=2048)
                    for n in (0, 63, 64, 65, 1023, 1024, 1025, 2049))
assert actual == expected
print("8 streams x 2048 bytes equal", digest(actual))
assert len(restarted) == len(expected)
diff = [i for i, (a, b) in enumerate(zip(restarted, expected)) if a != b]
assert diff and diff[0] == 1
print("restart control differing bytes", len(diff), "first offset", diff[0])
