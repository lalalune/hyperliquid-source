"""Static node #115 pair evidence. Execute only freshly compiled independent Rust."""
import csv
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == digest
elf = ELFFile(io.BytesIO(data))
print("RE-005 #115", digest, "Python", sys.version.split()[0], "capstone",
      cs.__version__, "pyelftools", elftools.__version__)
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                       elf.get_dwarf_info().structs, for_eh_frame=True)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
starts = {0x228dc90, 0x22962a0, 0x22999e0, 0x241cb90, 0x25e7c10,
          0x25e8bf0, 0x25e9f10, 0x25eab50, 0x2eabb50}
ins = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in starts:
            continue
        b, va = (int(row[k], 16) for k in ("end_va", "fde_va"))
        hdr = frames._parse_entry_at(va - eh["sh_addr"]).header
        assert (hdr.initial_location, hdr.address_range) == (a, b-a)
        off = next(elf.address_offsets(a, b-a))
        body = {i.address: i for i in decoder.disasm(data[off:off+b-a], a)}
        assert sum(i.size for i in body.values()) == b-a
        edges = [i for i in body.values() if i.group(cs.CS_GRP_JUMP)
                 and i.operands[0].type == cs.CS_OP_IMM]
        for i in edges:
            dest = i.operands[0].imm
            if a <= dest < b:
                assert dest in body
        print(f"FDE {va:x} [{a:x},{b:x}) insns={len(body)} direct jumps={len(edges)}")
        ins.update(body)
assert starts <= ins.keys()

rela = elf.get_section_by_name(".rela.dyn")
slots = {r["r_offset"]: r for r in rela.iter_relocations()
         if r["r_offset"] in (0x64e4d08, 0x64df508)}
fmt = slots[0x64e4d08]
assert (fmt["r_info_type"], fmt["r_addend"]) == (8, 0x2eabb50)
copy = slots[0x64df508]
assert copy["r_info_type"] == 6
assert elf.get_section(rela["sh_link"]).get_symbol(copy["r_info_sym"]).name == "memcpy"
print("RELATIVE 64e4d08 -> 2eabb50; GLOB_DAT 64df508 -> memcpy")

def rip(a):
    i = ins[a]
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return a + i.size + i.disp

assert rip(0x2296398) == 0x64e4d08 and rip(0x25e8cf9) == 0x64df508
assert rip(0x2eabb89) == rip(0x2eabbaa) == 0x455d40
pos = next(elf.address_offsets(0x455d40, 16))
digits = data[pos:pos+16]
print("455d40", digits)

# Selected dataflow and success branches, checked again after local mutations.
facts = """
228dc9e mov rbp, rdx
228dca1 mov rdx, rsi
228dca7 movabs rbx, 0x8000000000000000
228dcb1 cmp byte ptr [rcx + 0x1c], 2
228dcb5 jne 0x228dcbb
228dcb7 xor eax, eax
228dcb9 jmp 0x228dcda
228dccc mov byte ptr [rax + rsi], 0x92
228dcd7 mov rax, rbx
228dcda mov qword ptr [rsp + 0x28], rax
228dce8 mov qword ptr [rsp + 0x38], 0
228dcf1 mov qword ptr [rsp + 0x40], rcx
228dcf6 mov dword ptr [rsp + 0x48], 2
228dd03 lea rsi, [rsp + 0x28]
228dd08 call 0x22962a0
228dd16 jne 0x228dde3
228dd26 cmp r15, rbx
228dd29 je 0x228ddbd
228ddc2 mov rsi, rbp
228ddc5 mov rdx, r13
228ddc8 call 0x241cb90
228ddd2 jne 0x228de39
228dddc call 0x22999e0
22962c4 neg rax
22962c7 jno 0x22962d2
22962cd jmp 0x2296374
22962d2 mov qword ptr [rsp + 0x18], rdx
22962db mov edx, dword ptr [r15 + 0x20]
22962e7 call 0x25e7c10
2296310 je 0x2296348
2296367 mov qword ptr [r15], r12
229636a mov rdx, qword ptr [rsp + 0x18]
229638b mov esi, 0x2a
2296390 mov ecx, 0x14
2296395 xor r8d, r8d
2296398 call qword ptr [rip + 0x424e96a]
22963a1 mov rsi, rax
22963a4 call 0x25e8bf0
2299a01 neg rax
2299a04 jo 0x2299aa2
2299aa2 add r14, 4
25e7c2b cmp edx, 0x10
25e7c31 mov ebp, 0x90
25e7c36 cmovae ebp, eax
25e7c3d call 0x25eab50
25eab6f je 0x25eab93
25eab93 and sil, 0xf
25eab97 or sil, 0x90
2eabb62 mov word ptr [rdi], 0x7830
2eabb77 shr r10d, 4
2eabb84 test r8b, r11b
2eabb87 jne 0x2eabb9d
2eabb95 mov byte ptr [rdi + 2], al
2eabc29 movzx eax, byte ptr [rdx + r11]
2eabc31 shr r9d, 4
2eabc44 and eax, 0xf
2eabc5a jne 0x2eabc20
2eabc6a mov rdx, r9
25e8bfe cmp ebx, 0x20
25e8c28 cmp ebx, 0x100
25e8c44 mov byte ptr [rdi + r15], 0xd9
25e8c59 mov byte ptr [rdi + r15], bl
25e8cf9 call qword ptr [rip + 0x3ef6809]
241cb9d movzx ebp, byte ptr [rdx + 0x1b]
241cbc9 movzx ebp, byte ptr [rsi + 8]
241cd21 mov rax, qword ptr [rsi]
241cd2f call 0x25e9f10
"""
expected = {int(line.split()[0], 16): line.split(" ", 1)[1]
            for line in facts.strip().splitlines()}

def validate(rows, table):
    if not expected:
        raise ValueError("validate requires at least one expected fact")
    assert table == b"0123456789abcdef"
    for a, want in expected.items():
        i = rows[a]
        assert i.mnemonic + " " + i.op_str == want, (hex(a), i.op_str, want)

validate(ins, digits)
for a in expected:
    i = ins[a]
    print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
for a in (0x228dccc, 0x228ddc8, 0x2296390, 0x25e8c44, 0x455d40):
    rows, table = ins.copy(), digits
    if a == 0x455d40:
        table = digits.upper()
    else:
        raw = bytearray(ins[a].bytes)
        raw[-1] ^= 1
        rows[a] = next(decoder.disasm(bytes(raw), a))
    try:
        validate(rows, table)
    except AssertionError:
        print(f"rejected mutation {a:x}")
    else:
        raise RuntimeError("accepted corruption")

# Extract the fixed prefix from the immediate operands, then exercise the
# real crate across the existing synthetic record corpus with varying addresses.
def imm(a):
    return ins[a].operands[-1].imm

size = imm(0x2296390)
length = imm(0x229638b)
assert length == size * 2 + 2
assert imm(0x228dccc) == imm(0x25eab97) | (imm(0x228dcf6) & imm(0x25eab93))
prefix = bytes([imm(0x228dccc), imm(0x25e8c44), length]) + imm(0x2eabb62).to_bytes(2, "little")
crate = Path("src/node115-vote-choice-weight")
vectors = (crate / "tests/reference-vectors.txt").read_text().splitlines()[1:]
rustc = ["rustc", "+1.95.0", "--edition=2021", "-O"]
print(subprocess.check_output(rustc + ["--version"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    lib = root / "libnode115_vote_choice_weight.rlib"
    subprocess.run(rustc + ["--crate-type=rlib", "--crate-name=node115_vote_choice_weight",
                            crate / "lib.rs", "-o", lib], check=True)
    probe = root / "probe.rs"
    probe.write_text(f'#[path = "{(crate / "address_pair.rs").resolve()}"] mod pair;\n' + """
use std::io::{self, BufRead, Write};
fn main() {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for (index, line) in io::stdin().lock().lines().enumerate() {
        let row = line.unwrap();
        let mut fields = row.split_whitespace();
        let address = core::array::from_fn(|i| (index + i) as u8);
        let mut buf = [0; 77];
        let bytes = pair::encode_address_pair(&mut buf, &address,
            fields.next().unwrap().parse().unwrap(),
            fields.next().unwrap().parse().unwrap(),
            fields.next().unwrap().parse().unwrap());
        output.write_all(&[bytes.len() as u8]).unwrap();
        output.write_all(bytes).unwrap();
    }
}
""")
    exe = root / "probe"
    subprocess.run(rustc + [probe, "--extern", f"node115_vote_choice_weight={lib}", "-o", exe], check=True)
    stream = io.BytesIO(subprocess.check_output([exe], input="\n".join(vectors).encode()))
    lengths = []
    for n, line in enumerate(vectors):
        address = bytes((n+i) % 256 for i in range(size))
        hex_bytes = bytes(digits[k] for x in address for k in (x >> 4, x & 15))
        want = prefix + hex_bytes + bytes.fromhex(line.split()[3])
        got = stream.read(stream.read(1)[0])
        assert got == want, (n, got.hex(), want.hex())
        lengths.append(len(got))
    assert not stream.read() and len(lengths) == 7680
    print("pair fixtures matched", len(lengths), "min", min(lengths), "max", max(lengths))
