"""Static caller slices, plus a source-built Rust probe. Run from repository root."""
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
blob = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(blob).hexdigest() == digest
elf = ELFFile(io.BytesIO(blob))
print("RE-007 #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
hdr = elf.get_section_by_name(".eh_frame_hdr")
frame = elf.get_section_by_name(".eh_frame")
text = elf.get_section_by_name(".text")
table = hdr.data()
assert table[:4] == bytes.fromhex("011b033b")
count, = struct.unpack_from("<I", table, 8)
entries = {hdr["sh_addr"] + a: hdr["sh_addr"] + b
           for a, b in struct.iter_unpack("<ii", table[12:12 + count * 8])}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for start, end in [(0x3bf2be0, 0x3bf442e), (0x3bf4430, 0x3bf48df), (0x3bf4950, 0x3bf4af8)]:
    va = entries[start]
    off = va - frame["sh_addr"]
    assert 0 <= off <= frame["sh_size"] - 16
    length, cie, rel, size = struct.unpack_from("<IIiI", blob, frame["sh_offset"] + off)
    assert cie and length >= 12 and va + 8 + rel == start and start + size == end
    print(f"FDE {va:#x} {start:#x}..{end:#x} {size} B")
    pos = text["sh_offset"] + start - text["sh_addr"]
    ins = list(md.disasm(blob[pos:pos + size], start))
    assert sum(i.size for i in ins) == size
    code.update((i.address, i) for i in ins)

assert [a for a, i in code.items() if i.mnemonic == "call" and
        i.op_str == "0x3bf4950"] == [0x3bf4272, 0x3bf4837]
for lo, hi in [(0x3bf41fd, 0x3bf4281), (0x3bf45cf, 0x3bf462d), (0x3bf4778, 0x3bf4843)]:
    for a, i in code.items():
        if lo <= a < hi:
            print(f"{a:x} {i.bytes.hex():<24} {i.mnemonic} {i.op_str}".rstrip())

def sequence(pc, pattern):
    for expected in pattern.split("|"):
        i = code[pc]
        assert i.mnemonic + " " + i.op_str == expected, hex(pc)
        pc += i.size
    return pc

assert sequence(0x3bf4218, "call 0x4717150|test rax, rax|je 0x3bf4229|mov rax, qword ptr [rax]") == 0x3bf4225
sequence(0x3bf4227, "jmp 0x3bf422e")
sequence(0x3bf422b, "mov rax, r15|bswap rax")
sequence(0x3bf425f, "lea rdx, [rsp + 0x250]|mov rsi, r12|mov rcx, rbp|mov r8, qword ptr [rsp + 0x10]|call 0x3bf4950")
sequence(0x3bf45cf, "mov rcx, qword ptr [rbp + rcx + 0x18]|mov qword ptr [rsp + 0x78], rcx")
sequence(0x3bf4603, "bswap rcx")
sequence(0x3bf4778, "xor r15d, r15d")
sequence(0x3bf47c0, "lea rcx, [rax + 0x28]|mov qword ptr [rsp + 0x38], rcx|lea rdx, [rax + 0x18]|jmp 0x3bf47d8")
assert sequence(0x3bf47d3, "call 0x37c2ef0|test rax, rax|je 0x3bf481f|mov rbp, qword ptr [rdx + 8]|mov rax, rbp|add rax, r15|jb 0x3bf47fd") == 0x3bf47e9
sequence(0x3bf47e9, "mov rsi, qword ptr [rsp + 0x30]|mov r15, rax|cmp rsi, 2|jne 0x3bf47d0|jmp 0x3bf4790")
sequence(0x3bf47fd, "xor edi, edi|lea rsi, [rip + 0x287a172]|call qword ptr [rip + 0x28f069c]|add rbp, r15|mov rax, 0xffffffffffffffff|cmovb rbp, rax|mov rax, rbp|jmp 0x3bf47e9")
assert 0x3bf480c + code[0x3bf4806].operands[0].mem.disp == 0x64e4ea8
sequence(0x3bf481f, "mov rcx, qword ptr [rsp + 0x78]|lea rdi, [rsp + 0x30]|lea rdx, [rsp + 0x9c]|mov rsi, r14|mov r8, r15|call 0x3bf4950")

def key(pc, base, registers):
    # Apply four overlapping stack stores after bswap, requiring full definition.
    out = {}
    for _ in range(4):
        i = code[pc]
        dst, src = i.operands
        assert i.mnemonic == "mov" and dst.mem.base == cs.x86.X86_REG_RSP
        value = src.imm if src.type == cs.CS_OP_IMM else registers[i.reg_name(src.reg)]
        out.update(enumerate(value.to_bytes(dst.size, "little"), dst.mem.disp - base))
        pc += i.size
    assert set(out) == set(range(20))
    return bytes(out[j] for j in range(20)).hex()

limit = code[0x3bf480f].operands[1].imm & ((1 << 64) - 1)
values = [0, 1, 0x0123456789abcdef, 1 << 63, limit]
rows, expected = [], []
for token in values:
    for mapped in [None, *values]:
        tag = code[0x3bf4229 if mapped is None else 0x3bf4225]
        assert tag.mnemonic == "mov" and tag.op_str.startswith("cl, ")
        word = token if mapped is None else mapped
        rows.append(f"L {token} {mapped}")
        expected.append(key(0x3bf4231, 0x250, {"cl": tag.operands[1].imm,
                            "rax": int.from_bytes(word.to_bytes(8, "big"), "little")}))
    for terms in [[], [0], [limit], [limit - 1, 1], [limit, 1],
                  [1 << 63, 1 << 63], [limit, 0, 1, 0, 2], values]:
        total = carries = 0
        for term in terms:
            carry, low = divmod(total + term, 1 << 64)
            carries += carry
            total = limit if carry else low
        user = key(0x3bf4606, 0x9c, {"rcx": int.from_bytes(token.to_bytes(8, "big"), "little")})
        rows.append(" ".join(map(str, ["E", token, *terms])))
        expected.append(f"{user} {total} {carries}")

probe = r'''
#[path = "src/node115-risk-spot-balance-guards/src/caller_inputs.rs"]
mod inputs;
fn hex(key: [u8; 20]) -> String {
    key.iter().map(|v| format!("{v:02x}")).collect()
}
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut row = line.split_whitespace();
        let kind = row.next().unwrap();
        let token: u64 = row.next().unwrap().parse().unwrap();
        if kind == "L" {
            let mapped = match row.next().unwrap() {
                "None" => None, s => Some(s.parse().unwrap())
            };
            println!("{}", hex(inputs::lookup_user(token, mapped)));
        } else {
            let mut reports = 0;
            let (k, sum) = inputs::entry_request(token as usize,
                row.map(|s| s.parse().unwrap()), |v| {assert_eq!(v, 0); reports += 1;});
            println!("{} {sum} {reports}", hex(k));
        }
    }
}
'''
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["--version"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = Path(tmp) / "probe"
    subprocess.run(rust + ["--edition=2021", "-O", "-C", "overflow-checks=yes", "-", "-o", exe],
                   input=probe, text=True, check=True)
    actual = subprocess.check_output([exe], input="\n".join(rows), text=True).splitlines()
assert actual == expected
print("PASS 30 lookup + 40 entry cases")
for n in (0, 1, 32, 36, 40, 41):
    print(rows[n], "->", actual[n])
# Re-decode a corrupted target tag immediate, bypassing the outer digest check.
addr = 0x3bf461d
bad = bytearray(code[addr].bytes)
bad[-1] ^= 1
code[addr] = next(md.disasm(bytes(bad), addr))
wrong = key(0x3bf4606, 0x9c, {"rcx": 0})
assert wrong != actual[6].split()[0]
print("REJECT mutated 0x3bf461d tag", wrong, "!=", actual[6].split()[0])
