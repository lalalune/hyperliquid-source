"""Static #115 table/CFG checks and differential test of the local Rust crate."""
import collections
import hashlib
import platform
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_TESTS_EXACT = ['    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.03s', '     Running unittests lib.rs (work/f27/build/debug/deps/node115_two_span_projection-fe7cc5f7d7e33a67)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/adversarial.rs (work/f27/build/debug/deps/adversarial-f9de3b330e777499)', '', 'running 2 tests', 'test head_normalization_single_subtraction_and_wrapping_stride ... ok', 'test zero_count_and_exact_split_seam ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/projected_total.rs (work/f27/build/debug/deps/projected_total-6c5f8501b0101f42)', '', 'running 1 test', 'test wrapped_order_and_distinct_exits ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/target_emulation.rs (work/f27/build/debug/deps/target_emulation-05703ad2408c409f)', '', 'running 1 test', 'test spans_match_target_rows ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/target_vectors.rs (work/f27/build/debug/deps/target_vectors-09c1734ab6578ca1)', '', 'running 2 tests', 'test static_target_relation_boundary_vectors ... ok', 'test matches_the_branch_relation_for_u64_inputs ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_two_span_projection', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_EXACT else 'tests.txt'

EXPECTED_OFFLINE_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 lib.rs f1939d9f5eaa87d372bb708d0d9af01a3cea6a06a6e4cb306e8a856bcfe1ccfd', '3.12.3 capstone 5.0.7 elftools 0.32', 'FDE file cb4348 1000000074d4000010a0870072000000 [152e360,152e3d2) 37 03498aac7c2644baab2ce7d76e131d62319f0ef9c5526c628aecf00d16f63666', 'FDE file cb9224 1800000050230100b4178e007c010000 [159a9e0,159ab5c) 90 0958f89f4d35a08f3c1f3b85618bd960e8050f39019b08cb85c45781d13a0ab8', 'FDE file cb0644 4c00000070970000b46b840069120000 [14f7200,14f8469) 997 ac6718cd0d5927b2950f01bcb78e30678357337c0286159842bd63d7d686922b', 'FDE file 104a6b4 50000000b4d0000014f74a00e00d0000 [14f9dd0,14fabb0) 655 f44ed8b9f8c844a735221ab4d2d8db4fddf73dff89626de5e92d6f8509ad5841', '14f7fbe 4c8b6830 mov r13, qword ptr [rax + 0x30]', '14f7fc2 4c2b6838 sub r13, qword ptr [rax + 0x38]', '14f7fc6 0f821d040000 jb 0x14f83e9', '14f7fcc 488d5c2428 lea rbx, [rsp + 0x28]', '14f7fd1 4889df mov rdi, rbx', '14f7fd4 488bb42490000000 mov rsi, qword ptr [rsp + 0x90]', '14f7fdc e87f630300 call 0x152e360', '14f7fe1 4889df mov rdi, rbx', '14f7fe4 31f6 xor esi, esi', '14f7fe6 e8f5290a00 call 0x159a9e0', '14f7feb 4c01e8 add rax, r13', '14f7fee 0f824e040000 jb 0x14f8442', '14f83e9 488d3d9834f004 lea rdi, [rip + 0x4f03498]', '14f8442 488d3d5f38f004 lea rdi, [rip + 0x4f0385f]', '14fa66f 4c8b6b10 mov r13, qword ptr [rbx + 0x10]', '14fa673 4c2b6b18 sub r13, qword ptr [rbx + 0x18]', '14fa677 0f829f040000 jb 0x14fab1c', '14fa67d 488d7320 lea rsi, [rbx + 0x20]', '14fa681 488d7c2440 lea rdi, [rsp + 0x40]', '14fa686 e8d53c0300 call 0x152e360', '14fa68b 488d7c2440 lea rdi, [rsp + 0x40]', '14fa690 31f6 xor esi, esi', '14fa692 e849030a00 call 0x159a9e0', '14fa697 4c01e8 add rax, r13', '14fa69a 0f8285040000 jb 0x14fab25', '14fab1c 488d3d650df004 lea rdi, [rip + 0x4f00d65]', '14fab25 488d3d7c11f004 lea rdi, [rip + 0x4f0117c]', '152e360 4889f8 mov rax, rdi', '152e363 4c8b4618 mov r8, qword ptr [rsi + 0x18]', '152e367 4d85c0 test r8, r8', '152e36a 742b je 0x152e397', '152e36c 488b16 mov rdx, qword ptr [rsi]', '152e36f 488b4e10 mov rcx, qword ptr [rsi + 0x10]', '152e373 31ff xor edi, edi', '152e375 4839d1 cmp rcx, rdx', '152e378 480f43fa cmovae rdi, rdx', '152e37c 4829f9 sub rcx, rdi', '152e37f 4989d1 mov r9, rdx', '152e382 4929c9 sub r9, rcx', '152e385 4c89c7 mov rdi, r8', '152e388 4c29cf sub rdi, r9', '152e38b 7710 ja 0x152e39d', '152e38d 4901c8 add r8, rcx', '152e390 31ff xor edi, edi', '152e392 4c89c2 mov rdx, r8', '152e395 eb06 jmp 0x152e39d', '152e397 31c9 xor ecx, ecx', '152e399 31d2 xor edx, edx', '152e39b 31ff xor edi, edi', '152e39d 488b7608 mov rsi, qword ptr [rsi + 8]', '152e3a1 488d0c89 lea rcx, [rcx + rcx*4]', '152e3a5 48c1e104 shl rcx, 4', '152e3a9 4801f1 add rcx, rsi', '152e3ac 488d1492 lea rdx, [rdx + rdx*4]', '152e3b0 48c1e204 shl rdx, 4', '152e3b4 4801f2 add rdx, rsi', '152e3b7 488d3cbf lea rdi, [rdi + rdi*4]', '152e3bb 48c1e704 shl rdi, 4', '152e3bf 4801f7 add rdi, rsi', '152e3c2 488908 mov qword ptr [rax], rcx', '152e3c5 48895008 mov qword ptr [rax + 8], rdx', '152e3c9 48897010 mov qword ptr [rax + 0x10], rsi', '152e3cd 48897818 mov qword ptr [rax + 0x18], rdi', '152e3d1 c3 ret', '159a9e0 50 push rax', '159a9e1 4c8b07 mov r8, qword ptr [rdi]', '159a9e4 488b4708 mov rax, qword ptr [rdi + 8]', '159a9e8 48b9cdcccccccccccccc movabs rcx, 0xcccccccccccccccd', '159a9f2 4939c0 cmp r8, rax', '159a9f5 0f849a000000 je 0x159aa95', '159a9fb 4c29c0 sub rax, r8', '159a9fe 48f7e1 mul rcx', '159aa01 48c1ea06 shr rdx, 6', '159aa05 4983c048 add r8, 0x48', '159aa09 488d0584dbecfe lea rax, [rip - 0x113247c]', '159aa10 4d8b48b8 mov r9, qword ptr [r8 - 0x48]', '159aa14 4e630c88 movsxd r9, dword ptr [rax + r9*4]', '159aa18 4901c1 add r9, rax', '159aa1b 41ffe1 jmp r9', '159aa1e 4d8b48d0 mov r9, qword ptr [r8 - 0x30]', '159aa22 eb5b jmp 0x159aa7f', '159aa24 6666662e0f1f840000000000 nop word ptr cs:[rax + rax]', '159aa30 450fb648f3 movzx r9d, byte ptr [r8 - 0xd]', '159aa35 452a48f2 sub r9b, byte ptr [r8 - 0xe]', '159aa39 0f8210010000 jb 0x159ab4f', '159aa3f 450fb6d1 movzx r10d, r9b', '159aa43 4d0350d0 add r10, qword ptr [r8 - 0x30]', '159aa47 49c7c1ffffffff mov r9, 0xffffffffffffffff', '159aa4e 4d0f42d1 cmovb r10, r9', '159aa52 4d0310 add r10, qword ptr [r8]', '159aa55 7228 jb 0x159aa7f', '159aa57 4d89d1 mov r9, r10', '159aa5a eb23 jmp 0x159aa7f', '159aa5c 0f1f4000 nop dword ptr [rax]', '159aa60 4d8b48c8 mov r9, qword ptr [r8 - 0x38]', '159aa64 eb19 jmp 0x159aa7f', '159aa66 662e0f1f840000000000 nop word ptr cs:[rax + rax]', '159aa70 4d8b48d0 mov r9, qword ptr [r8 - 0x30]', '159aa74 4d8b50e0 mov r10, qword ptr [r8 - 0x20]', '159aa78 4d39ca cmp r10, r9', '159aa7b 4d0f42ca cmovb r9, r10', '159aa7f 4c01ce add rsi, r9', '159aa82 0f82ba000000 jb 0x159ab42', '159aa88 4983c050 add r8, 0x50', '159aa8c 48ffca dec rdx', '159aa8f 0f857bffffff jne 0x159aa10', '159aa95 4c8b4710 mov r8, qword ptr [rdi + 0x10]', '159aa99 488b4718 mov rax, qword ptr [rdi + 0x18]', '159aa9d 4939c0 cmp r8, rax', '159aaa0 0f8497000000 je 0x159ab3d', '159aaa6 4c29c0 sub rax, r8', '159aaa9 48f7e1 mul rcx', '159aaac 48c1ea06 shr rdx, 6', '159aab0 4983c048 add r8, 0x48', '159aab4 488d05e9daecfe lea rax, [rip - 0x1132517]', '159aabb 0f1f440000 nop dword ptr [rax + rax]', '159aac0 498b48b8 mov rcx, qword ptr [r8 - 0x48]', '159aac4 48630c88 movsxd rcx, dword ptr [rax + rcx*4]', '159aac8 4801c1 add rcx, rax', '159aacb ffe1 jmp rcx', '159aacd 498b48d0 mov rcx, qword ptr [r8 - 0x30]', '159aad1 eb5c jmp 0x159ab2f', '159aad3 666666662e0f1f840000000000 nop word ptr cs:[rax + rax]', '159aae0 410fb648f3 movzx ecx, byte ptr [r8 - 0xd]', '159aae5 412a48f2 sub cl, byte ptr [r8 - 0xe]', '159aae9 7264 jb 0x159ab4f', '159aaeb 0fb6f9 movzx edi, cl', '159aaee 490378d0 add rdi, qword ptr [r8 - 0x30]', '159aaf2 48c7c1ffffffff mov rcx, 0xffffffffffffffff', '159aaf9 480f42f9 cmovb rdi, rcx', '159aafd 490338 add rdi, qword ptr [r8]', '159ab00 722d jb 0x159ab2f', '159ab02 4889f9 mov rcx, rdi', '159ab05 eb28 jmp 0x159ab2f', '159ab07 660f1f840000000000 nop word ptr [rax + rax]', '159ab10 498b48c8 mov rcx, qword ptr [r8 - 0x38]', '159ab14 eb19 jmp 0x159ab2f', '159ab16 662e0f1f840000000000 nop word ptr cs:[rax + rax]', '159ab20 498b48d0 mov rcx, qword ptr [r8 - 0x30]', '159ab24 498b78e0 mov rdi, qword ptr [r8 - 0x20]', '159ab28 4839cf cmp rdi, rcx', '159ab2b 480f42cf cmovb rcx, rdi', '159ab2f 4801ce add rsi, rcx', '159ab32 720e jb 0x159ab42', '159ab34 4983c050 add r8, 0x50', '159ab38 48ffca dec rdx', '159ab3b 7583 jne 0x159aac0', '159ab3d 4889f0 mov rax, rsi', '159ab40 59 pop rcx', '159ab41 c3 ret', '159ab42 488d3d3f40e604 lea rdi, [rip + 0x4e6403f]', '159ab49 ff15d149f404 call qword ptr [rip + 0x4f449d1]', '159ab4f 488d3d6210e604 lea rdi, [rip + 0x4e61062]', '159ab56 ff15ec4cf404 call qword ptr [rip + 0x4f44cec]', 'table 468594 8a241301dc2413019c241301cc241301 0x159aa1e 0x159aa70 0x159aa30 0x159aa60', 'table 4685a4 292513017c2513013c2513016c251301 0x159aacd 0x159ab20 0x159aae0 0x159ab10', 'rustc 1.95.0 (59807616e 2026-04-14)', 'Rust matches 3840 input SHA256 b0de8b7f2a5ace9f76f0f7085ebc2d3e7d5ea486bddac2b72ed1ab20e58e8d43', "Counter({'Ok': 1860, 'Err(InitialBorrow)': 960, 'Err(FinalCarry)': 546, 'Err(FoldCarry)': 366, 'Err(ByteBorrow)': 108})", 'mutant second table tag 0/1 swap mismatches 104']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if tests_exact_mismatch(open(_exact_dir / 'tests.txt').read().splitlines()):
    raise AssertionError('tests.txt exact mismatch')
if offline_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


if not __debug__:
    raise SystemExit("assertions required")
sha = lambda data: hashlib.sha256(data).hexdigest()
binary = Path("artifacts/node/115/hl-node")
source = Path("src/node115-two-span-projection/lib.rs")
out = Path("work/f27")
out.mkdir(exist_ok=True, parents=True)
with binary.open("rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "lib.rs", sha(source.read_bytes()))
print(platform.python_version(), "capstone", cs.__version__, "elftools", elftools.__version__)
f = binary.open("rb")
elf = ELFFile(f)
eh = elf.get_section_by_name(".eh_frame")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    f.seek(next(elf.address_offsets(va, size)))
    return f.read(size)


def body(off, start, end):
    va = eh["sh_addr"] + off - eh["sh_offset"]
    raw = read(va, 16)
    length, back, disp, size = struct.unpack("<IIiI", raw)
    cie = va + 4 - back
    # Both observed CIEs use DW_EH_PE_pcrel | sdata4 for initial_location.
    assert read(cie + 8, 17).startswith((
        bytes.fromhex("017a5200017810011b"),
        bytes.fromhex("017a504c5200017810079b11244b051b1b")))
    assert length >= 12 and va + 8 + disp == start and size == end - start
    data = read(start, size)
    ins = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == size
    print(f"FDE file {off:x} {raw.hex()} [{start:x},{end:x})", len(ins), sha(data))
    return ins


def dump(ins):
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


leaf = body(0xcb4348, 0x152e360, 0x152e3d2)
fold = body(0xcb9224, 0x159a9e0, 0x159ab5c)
for caller, begin, site, after, borrow, carry in [
    (body(0xcb0644, 0x14f7200, 0x14f8469), 0x14f7fbe, 0x14f7fdc,
     0x14f7fe6, 0x14f83e9, 0x14f8442),
    (body(0x104a6b4, 0x14f9dd0, 0x14fabb0), 0x14fa66f, 0x14fa686,
     0x14fa692, 0x14fab1c, 0x14fab25),
]:
    seq = [i for a, i in caller.items() if begin <= a <= after + 8]
    dump(seq)
    for address, target in [(site, min(leaf)), (after, min(fold))]:
        call = caller[address]
        assert call.mnemonic == "call" and call.operands[0].imm == target
    assert seq[-4].op_str == "esi, esi" and seq[-4].mnemonic == "xor"
    assert seq[-2].op_str == "rax, r13" and seq[-2].mnemonic == "add"
    assert [i.operands[0].imm for i in seq if i.mnemonic == "jb"] == [borrow, carry]
    dump([caller[borrow], caller[carry]])

for code in (leaf, fold):
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in code
dump(leaf.values())
dump(fold.values())


def decode(base, raw):
    return tuple(base + d for d in struct.unpack("<4i", raw))


tables = []
for pc, expected in [(0x159aa09, (0x159aa1e, 0x159aa70, 0x159aa30, 0x159aa60)),
                     (0x159aab4, (0x159aacd, 0x159ab20, 0x159aae0, 0x159ab10))]:
    i = fold[pc]
    assert i.mnemonic == "lea" and i.reg_name(i.operands[1].mem.base) == "rip"
    base = pc + i.size + i.operands[1].mem.disp
    raw = read(base, 16)
    entries = decode(base, raw)
    print(f"table {base:x}", raw.hex(), *map(hex, entries))
    assert entries == expected and all(a in fold for a in entries)
    tables.append(entries)
f.close()

MAX = 2**64 - 1


def model(lhs, rhs, head, count, slots, dispatch):
    if lhs < rhs:
        return "Err(InitialBorrow)"
    total = 0
    for k in range(head, head + count):
        row = slots[k % len(slots)]
        arm = dispatch[int(k >= len(slots))][row[0]]
        if arm in (0x159aa1e, 0x159aacd):
            value = row[3]
        elif arm in (0x159aa70, 0x159ab20):
            value = min(row[3], row[5])
        elif arm in (0x159aa30, 0x159aae0):
            delta = ((row[7] >> 24) & 255) - ((row[7] >> 16) & 255)
            if delta < 0:
                return "Err(ByteBorrow)"
            value = min(MAX, row[3] + delta + row[9])
        else:
            assert arm in (0x159aa60, 0x159ab10)
            value = row[2]
        total += value
        if total > MAX:
            return "Err(FoldCarry)"
    result = lhs - rhs + total
    return "Err(FinalCarry)" if result > MAX else f"Ok({result})"


# Swap two valid signed offsets in the second table, keeping all CFG targets valid.
corrupt = [tables[0], decode(base, raw[4:8] + raw[:4] + raw[8:])]
cases = []
for tag in range(4):
    for x, y, z in [(13, 5, 3), (3, MAX, 7), (MAX - 1, 0, 0), (1, 2, MAX)]:
        for lo, hi in [(0, 255), (255, 0), (7, 7), (3, 5)]:
            record = (tag, 99, 17, x, 88, y, 44, (hi << 24) | (lo << 16), 55, z)
            for other in (0, 1, MAX):
                pad = (0, 0, 0, other, 0, 0, 0, 0, 0, 0)
                for head, count in [(0, 0), (0, 1), (0, 2), (1, 1), (1, 2)]:
                    for lhs, rhs in [(0, 0), (3, 4), (MAX, 1), (9, 4)]:
                        cases.append((lhs, rhs, head, count, [record, pad]))

rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
rlib = out / "libprojection.rlib"
subprocess.run(rust + ["--edition=2021", "-O", "--crate-name=projection",
                       "--crate-type=rlib", str(source), "-o", str(rlib)], check=True)
runner = out / "compare"
subprocess.run(rust + ["--edition=2021", "-O", "--extern", f"projection={rlib}",
                       "-", "-o", str(runner)], check=True, text=True, input=r'''
use std::io::Read;
fn main() {
    let mut input = std::io::stdin().lock();
    let mut buf = [0u8; 192];
    while input.read_exact(&mut buf).is_ok() {
        let field = |i: usize| u64::from_le_bytes(buf[i..i+8].try_into().unwrap());
        let records = [buf[32..112].try_into().unwrap(), buf[112..].try_into().unwrap()];
        println!("{:?}", projection::projected_total(field(0), field(8), &records,
                                                    field(16) as usize, field(24) as usize));
    }
}
''')
inputs = b"".join(struct.pack("<24Q", a, b, h, n, *r[0], *r[1]) for a, b, h, n, r in cases)
actual = subprocess.check_output([runner], input=inputs).decode().splitlines()
assert len(actual) == len(cases)
changed = 0
for case, got in zip(cases, actual):
    expected = model(*case, tables)
    assert got == expected, (case, got, expected)
    changed += got != model(*case, corrupt)
print("Rust matches", len(actual), "input SHA256", sha(inputs))
print(collections.Counter(v.split("(")[0] if v.startswith("Ok") else v for v in actual))
print("mutant second table tag 0/1 swap mismatches", changed)
assert changed > 0
