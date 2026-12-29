"""RE-001 #3906. Run from repository root. Only the independent Rust probe runs."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'FDE 1199164 [2cf8390,2cf83e5) 27 insns e1a2bb0a49c09487adf8c2464299b594517d5263c3d099aab5b5c6a52c9b5c0d', 'FDE 10aecdc [1d77b20,1d77b67) 21 insns 4abc0f8565ea24bc09e78ff81e31fd540a7442e0566843ae90d55bff39199b8c', 'FDE fdf984 [5c56920,5c569d8) 54 insns dd8f59ca2641bd1cb4e8dd2c2b61b12660f9cc9e7c004a7aeb708cdc018b7bbd', 'FDE cc31bc [16817e0,16818a8) 48 insns 002f50151d50c9884dc671db9023071d4db87bb150a52d4b510e653c39a293ba', 'FDE 10b83b4 [1daeb80,1daec72) 77 insns d30658ea1041753742b5ebf322eb91f121e4bf8cbdbdde437f2e6e9614967bf8', 'rejected byte +22 03->01', 'rejected byte +0 77->73', 'LSDA 1c72b0 ff9b15011013082e001b16000031084101390e0000 call 1d77b36 cleanup 1d77b4e', 'rejected byte +7 2e->00', 'LSDA 27898c ffff01080e0b3a00193c0000 call 2cf83a4 cleanup 2cf83ca', 'rejected byte +6 3a->00', '5c569b8 -> RELATIVE 64df570 -> 16817e0', '168187d -> RELATIVE 64e0a98 -> 1689420', '16818a2 -> RELATIVE 64df6b8 -> 1680e80', '1daec19 -> RELATIVE 64df4a0 -> 635de30', '2cf83d7 -> RELATIVE 64df4a0 -> 635de30', '2cf8397 48837f1800 cmp qword ptr [rdi + 0x18], 0', '2cf839c 7521 jne 0x2cf83bf', '2cf839e 4889f7 mov rdi, rsi', '2cf83a1 4889de mov rsi, rbx', '2cf83a4 e877f707ff call 0x1d77b20', '1d77b27 488b5728 mov rdx, qword ptr [rdi + 0x28]', '1d77b2b 488b4718 mov rax, qword ptr [rdi + 0x18]', '1d77b2f 488b7720 mov rsi, qword ptr [rdi + 0x20]', '1d77b33 4889c7 mov rdi, rax', '1d77b36 e8e5eded03 call 0x5c56920', '5c56928 4889d3 mov rbx, rdx', '5c5692b 4989f6 mov r14, rsi', '5c5692e 4839f2 cmp rdx, rsi', '5c56931 7776 ja 0x5c569a9', '5c569a9 488d0de8ba8600 lea rcx, [rip + 0x86bae8]', '5c569b0 31ff xor edi, edi', '5c569b2 4889de mov rsi, rbx', '5c569b5 4c89f2 mov rdx, r14', '5c569b8 ff15b28b8800 call qword ptr [rip + 0x888bb2]', '16817e8 4839d7 cmp rdi, rdx', '16817eb 763b jbe 0x1681828', '1681828 4839d6 cmp rsi, rdx', '168182b 7740 ja 0x168186d', '168186d 488975f8 mov qword ptr [rbp - 8], rsi', '1681871 488955f0 mov qword ptr [rbp - 0x10], rdx', '1681875 488d45f8 lea rax, [rbp - 8]', '1681879 488945d0 mov qword ptr [rbp - 0x30], rax', '168187d 488b0514f2e504 mov rax, qword ptr [rip + 0x4e5f214]', '1681884 488945d8 mov qword ptr [rbp - 0x28], rax', '1681888 488d55f0 lea rdx, [rbp - 0x10]', '168188c 488955e0 mov qword ptr [rbp - 0x20], rdx', '1681890 488945e8 mov qword ptr [rbp - 0x18], rax', '1681894 488d3de441dcfe lea rdi, [rip - 0x123be1c]', '168189b 488d75d0 lea rsi, [rbp - 0x30]', '168189f 4889ca mov rdx, rcx', '16818a2 ff1510dee504 call qword ptr [rip + 0x4e5de10]', '1d77b4e 4989c6 mov r14, rax', '1d77b51 4889df mov rdi, rbx', '1d77b54 e827700300 call 0x1daeb80', '1d77b59 4c89f7 mov rdi, r14', '1d77b5c e8ef8e6704 call 0x63f0a50', '1daeb88 488b07 mov rax, qword ptr [rdi]', '1daeb8b 4885c0 test rax, rax', '1daeb8e 746f je 0x1daebff', '1daeb90 83f801 cmp eax, 1', '1daeb93 0f8586000000 jne 0x1daec1f', '1daeb99 488b4708 mov rax, qword ptr [rdi + 8]', '1daeb9d 89c1 mov ecx, eax', '1daeb9f 83e103 and ecx, 3', '1daeba2 8d51fe lea edx, [rcx - 2]', '1daeba5 83fa02 cmp edx, 2', '1daeba8 7275 jb 0x1daec1f', '1daebaa 4885c9 test rcx, rcx', '1daebad 7470 je 0x1daec1f', '1daebaf 488d58ff lea rbx, [rax - 1]', '1daebb3 4c8b70ff mov r14, qword ptr [rax - 1]', '1daebff 488b7710 mov rsi, qword ptr [rdi + 0x10]', '1daec03 4885f6 test rsi, rsi', '1daec06 7417 je 0x1daec1f', '1daec08 488b7f08 mov rdi, qword ptr [rdi + 8]', '1daec0c 31d2 xor edx, edx', '1daec19 ff2581087304 jmp qword ptr [rip + 0x4730881]', '2cf83ca 4989c6 mov r14, rax', '2cf83cd be28000000 mov esi, 0x28', '2cf83d2 4889df mov rdi, rbx', '2cf83d5 31d2 xor edx, edx', '2cf83d7 ff15c3707e03 call qword ptr [rip + 0x37e70c3]', '2cf83dd 4c89f7 mov rdi, r14', '2cf83e0 e86b866f03 call 0x63f0a50', 'read.rs 422 69 1072616e676520656e6420696e64657820c022206f7574206f662072616e676520666f7220736c696365206f66206c656e67746820c000', 'rustc 1.95.0 (59807616e 2026-04-14)', 'range end index 1 out of range for slice of length 0', 'range end index 2 out of range for slice of length 1', 'range end index 18446744073709551615 out of range for slice of length 12']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3906 node115", digest, "capstone", capstone.__version__)
with target.open("rb") as stream:
    elf = ELFFile(stream)
    segments = [(s["p_vaddr"], s.data()) for s in elf.iter_segments("PT_LOAD")]
    rela = elf.get_section_by_name(".rela.dyn")
    rel = {addr: addend for addr, info, addend in struct.iter_unpack("<QQq", rela.data())
           if info == 8}


def read(va, n):
    for base, data in segments:
        if base <= va and va + n <= base + len(data):
            return data[va-base:va-base+n]
    raise ValueError(hex(va))


def relative(va):
    return va + struct.unpack("<i", read(va, 4))[0]


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
# ELF FDE addresses from work/index/node-115-fde.tsv. Decode actual PC-relative
# starts, ranges and LSDA pointers under the two observed CIE encodings.
for fde, start, size, lsda in [
    (0x1199164, 0x2cf8390, 85, 0x27898c),
    (0x10aecdc, 0x1d77b20, 71, 0x1c72b0),
    (0xfdf984, 0x5c56920, 184, None),
    (0xcc31bc, 0x16817e0, 200, None),
    (0x10b83b4, 0x1daeb80, 242, 0x1ca910),
]:
    cie = fde + 4 - int.from_bytes(read(fde+4, 4), "little")
    if lsda:
        assert read(cie+8, 11) == bytes.fromhex("017a504c5200017810079b")
        assert read(cie+23, 2) == b"\x1b\x1b"
        assert read(fde+16, 1) == b"\x04" and relative(fde+17) == lsda
    else:
        assert read(cie+8, 9) == bytes.fromhex("017a5200017810011b")
    assert relative(fde+8) == start and int.from_bytes(read(fde+12, 4), "little") == size
    body = read(start, size)
    decoded = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in decoded.values()) == size
    for i in decoded.values():
        if i.mnemonic.startswith("j") and i.operands[0].type == capstone.CS_OP_IMM:
            assert i.operands[0].imm in decoded
    ins.update(decoded)
    print(f"FDE {fde:x} [{start:x},{start+size:x}) {len(decoded)} insns", hashlib.sha256(body).hexdigest())


def landing(table, base, call, pad):
    # Only the single-byte ULEB subset occurs in these two call-site tables.
    assert table[:2] in (b"\xff\xff", b"\xff\x9b")
    pos = 2 if table[1] == 255 else 3
    assert table[pos] == 1
    rows = table[pos+2:pos+2+table[pos+1]]
    assert len(rows) == table[pos+1] and max(rows) < 128
    hits = [(base+lp, action) for off, length, lp, action in struct.iter_unpack("4B", rows)
            if base+off <= call and call+ins[call].size <= base+off+length]
    assert hits == [(pad, 0)] and pad in ins


def strict_bound(code):
    i = next(md.disasm(code, 0x5c56931))
    assert i.mnemonic == "ja" and i.operands[0].imm == 0x5c569a9


def reject(check, data, offset, value):
    bad = bytearray(data)
    bad[offset] = value
    try:
        check(bad)
    except AssertionError:
        print(f"rejected byte +{offset} {data[offset]:02x}->{value:02x}")
        return
    raise AssertionError("mutation accepted")


def tagged(code):
    decoded = [(i.mnemonic, i.op_str) for i in md.disasm(code, 0x1daeb8b)]
    assert decoded == [
        ("test", "rax, rax"), ("je", "0x1daebff"), ("cmp", "eax, 1"),
        ("jne", "0x1daec1f"), ("mov", "rax, qword ptr [rdi + 8]"),
        ("mov", "ecx, eax"), ("and", "ecx, 3"), ("lea", "edx, [rcx - 2]"),
        ("cmp", "edx, 2"), ("jb", "0x1daec1f"), ("test", "rcx, rcx"),
        ("je", "0x1daec1f"), ("lea", "rbx, [rax - 1]"),
    ]


dispatch = read(0x1daeb8b, 0x1daebb3 - 0x1daeb8b)
tagged(dispatch)
reject(tagged, dispatch, 0x1daeba1 - 0x1daeb8b, 1)  # mask 3 -> 1
strict_bound(read(0x5c56931, 2))
reject(strict_bound, read(0x5c56931, 2), 0, 0x73)  # ja -> jae
for addr, base, call, pad, index in [
    (0x1c72b0, 0x1d77b20, 0x1d77b36, 0x1d77b4e, 7),
    (0x27898c, 0x2cf8390, 0x2cf83a4, 0x2cf83ca, 6),
]:
    table = read(addr, 21 if index == 7 else 12)
    print(f"LSDA {addr:x} {table.hex()} call {call:x} cleanup {pad:x}")
    def check(data):
        landing(data, base, call, pad)
    check(table)
    reject(check, table, index, 0)

for site, dest in [(0x2cf83a4, 0x1d77b20), (0x1d77b36, 0x5c56920),
                   (0x1d77b54, 0x1daeb80), (0x1d77b5c, 0x63f0a50), (0x2cf83e0, 0x63f0a50)]:
    assert ins[site].mnemonic == "call" and ins[site].operands[0].imm == dest


def rip(site):
    i = ins[site]
    assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
    return site + i.size + i.disp


for site, dest in [(0x5c569b8, 0x16817e0), (0x168187d, 0x1689420),
                   (0x16818a2, 0x1680e80), (0x1daec19, 0x635de30), (0x2cf83d7, 0x635de30)]:
    assert rel[rip(site)] == dest
    print(f"{site:x} -> RELATIVE {rip(site):x} -> {dest:x}")

for lo, hi in [(0x2cf8397, 0x2cf83a9), (0x1d77b27, 0x1d77b3b),
               (0x5c56928, 0x5c56933), (0x5c569a9, 0x5c569be),
               (0x16817e8, 0x16817ed), (0x1681828, 0x168182d), (0x168186d, 0x16818a8),
               (0x1d77b4e, 0x1d77b61), (0x1daeb88, 0x1daebb7),
               (0x1daebff, 0x1daec0e), (0x1daec19, 0x1daec1f), (0x2cf83ca, 0x2cf83e5)]:
    for va, i in ins.items():
        if lo <= va < hi:
            print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

loc = rip(0x5c569a9)
length, line, col = struct.unpack("<QII", read(loc+8, 16))
assert read(rel[loc], length).endswith(b"/serde_json/src/read.rs") and (line, col) == (422, 69)
fmt = read(rip(0x1681894), 55)
assert fmt[0] == 16 and fmt[17:19] == b"\xc0\x22" and fmt[53:] == b"\xc0\x00"
template = fmt[1:17].decode() + "{}" + fmt[19:53].decode() + "{}"
print("read.rs", line, col, fmt.hex())
expected = [template.format(c, n) for n, c in [(0, 1), (1, 2), (12, 2**64-1)]]
rust = ["rustc", "+1.95.0", "--edition=2024", "-O", "-Cpanic=unwind"]
print(subprocess.check_output(rust[:2]+["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = tmp + "/libnode115_json_error_position.rlib"
    subprocess.run(rust + ["--crate-name=node115_json_error_position", "--crate-type=rlib",
                           "src/node115-json-error-position/lib.rs", "-o", lib], check=True)
    subprocess.run(rust + [packet/"probe.rs", "--extern", "node115_json_error_position="+lib,
                           "-o", tmp+"/probe"], check=True)
    actual = subprocess.check_output([tmp+"/probe"], text=True).splitlines()
    assert actual == expected, (actual, expected)
    print(*actual, sep="\n")
