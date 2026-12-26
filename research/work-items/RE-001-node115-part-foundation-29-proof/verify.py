"""RE-001 foundation 29. Run from repository root, with assertions enabled."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_EXACT = ['RE-001 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 base a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277', 'capstone 5.0.7 pyelftools 0.32', 'FDE 13ccc08 [5c8f4c0,5c902df) 770 instructions', 'FDE fe3448 [5cab560,5cab971) 275 instructions', 'FDE fe1ffc [5c8e8c0,5c8eb16) 156 instructions', 'FDE fe1fd8 [5c8e790,5c8e8b3) 82 instructions', 'FDE fe28a4 [5ca1930,5ca19b9) 83 instructions', '5c8f750 call [64e0938] -> 0x5cab560', '5c8f766 call [64e09b0] -> 0x5c8e8c0', '5c8ff30 call [64e0938] -> 0x5cab560', '5c8ff4a call [64e09b0] -> 0x5c8e8c0', '5c8faa2 call [64ec690] -> mkdir', '5c90129 call [64ec690] -> mkdir', 'errno 2 leaf 0x5ca1989', '5c8e7ff 807c11ff2f cmp byte ptr [rcx + rdx - 1], 0x2f', '5c8e804 4c89d9 mov rcx, r11', '5c8e807 75e7 jne 0x5c8e7f0', '5c8e825 b10a mov cl, 0xa', '5c8e827 4829c2 sub rdx, rax', '5c8e82a 743c je 0x5c8e868', '5c8e82c 4883fa01 cmp rdx, 1', '5c8e830 742f je 0x5c8e861', '5c8e861 803e2e cmp byte ptr [rsi], 0x2e', '5c8e864 7402 je 0x5c8e868', '5c8e866 b109 mov cl, 9', '5c8e868 4901d0 add r8, rdx', '5c8e86b 4c8907 mov qword ptr [rdi], r8', '5c8e86e 884f08 mov byte ptr [rdi + 8], cl', '5cab5f4 e89731feff call 0x5c8e790', '5cab61d 482b7598 sub rsi, qword ptr [rbp - 0x68]', '5cab621 0f82ca020000 jb 0x5cab8f1', '5cab627 49897608 mov qword ptr [r14 + 8], rsi', '5cab62b b002 mov al, 2', '5cab62d 803b0a cmp byte ptr [rbx], 0xa', '5cab630 4989f4 mov r12, rsi', '5cab633 749b je 0x5cab5d0', '5c8e9a6 e8e5fdffff call 0x5c8e790', '5c8e9ab 80bd68ffffff0a cmp byte ptr [rbp - 0x98], 0xa', '5c8e9b2 0f8522010000 jne 0x5c8eada', '5c8e9b8 4889da mov rdx, rbx', '5c8e9bb 482b9560ffffff sub rdx, qword ptr [rbp - 0xa0]', '5c8e9c2 0f8229010000 jb 0x5c8eaf1', '5c8e9c8 488955a8 mov qword ptr [rbp - 0x58], rdx', '5c8e9cc 4889d3 mov rbx, rdx', '5c8e9cf 4883fa01 cmp rdx, 1', '5c8e9d3 77cb ja 0x5c8e9a0', '5c8f73d 66c78548fdffff0102 mov word ptr [rbp - 0x2b8], 0x201', '5c8f746 488dbd60ffffff lea rdi, [rbp - 0xa0]', '5c8f74d 4c89e6 mov rsi, r12', '5c8f750 ff15e2118500 call qword ptr [rip + 0x8511e2]', '5c8f756 0fb68560ffffff movzx eax, byte ptr [rbp - 0xa0]', '5c8f75d 04f9 add al, 0xf9', '5c8f75f 3c02 cmp al, 2', '5c8f761 771d ja 0x5c8f780', '5c8f763 4c89e7 mov rdi, r12', '5c8f766 ff1544128500 call qword ptr [rip + 0x851244]', '5c8f76c 48899598feffff mov qword ptr [rbp - 0x168], rdx', '5c8f792 488945b0 mov qword ptr [rbp - 0x50], rax', '5c8f796 41803e2f cmp byte ptr [r14], 0x2f', '5c8f79a 4c89b520ffffff mov qword ptr [rbp - 0xe0], r14', '5c8f7a1 4c89bd28ffffff mov qword ptr [rbp - 0xd8], r15', '5c8f96e 488b75d0 mov rsi, qword ptr [rbp - 0x30]', '5c8f972 4c89fa mov rdx, r15', '5c8f975 ff158dfb8400 call qword ptr [rip + 0x84fb8d]', '5c8fb14 e8171e0100 call 0x5ca1930', '5c8fb19 eb19 jmp 0x5c8fb34', '5c8fb34 84c0 test al, al', '5c8fb36 0f85e9010000 jne 0x5c8fd25', '5c8fb3c 4c89b510fdffff mov qword ptr [rbp - 0x2f0], r14', '5c8fb43 4c89e7 mov rdi, r12', '5c8fb46 e84550feff call 0x5c74b90', '5c8fb4b 48ff45a8 inc qword ptr [rbp - 0x58]', '5c8fb4f 488b45b0 mov rax, qword ptr [rbp - 0x50]', '5c8fb53 4989c6 mov r14, rax', '5c8fb56 4c8bbd98feffff mov r15, qword ptr [rbp - 0x168]', '5c8fb5d 4885c0 test rax, rax', '5c8fb60 48bb8080808080808080 movabs rbx, 0x8080808080808080', '5c8fb6a 0f85a0fbffff jne 0x5c8f710', '5c8feae 4a891c29 mov qword ptr [rcx + r13], rbx', '5c8feb2 488b45c8 mov rax, qword ptr [rbp - 0x38]', '5c8feb6 4a89442908 mov qword ptr [rcx + r13 + 8], rax', '5c8febb 49ffc4 inc r12', '5c8febe 4c89a530ffffff mov qword ptr [rbp - 0xd0], r12', '5c8fec5 4983c510 add r13, 0x10', '5c8fec9 4c897dc8 mov qword ptr [rbp - 0x38], r15', '5c8ffe0 4983c5f0 add r13, -0x10', '5c8ffe4 4c396dd0 cmp qword ptr [rbp - 0x30], r13', '5c8ffe8 74ab je 0x5c8ff95', '5c8ffea 498b75f0 mov rsi, qword ptr [r13 - 0x10]', '5c8ffee 4d8b65f8 mov r12, qword ptr [r13 - 8]', '5ca1930 ffcf dec edi', '5ca1932 83ff79 cmp edi, 0x79', '5ca1935 776d ja 0x5ca19a4', '5ca1937 488d05e26fcafa lea rax, [rip - 0x535901e]', '5ca193e 48630cb8 movsxd rcx, dword ptr [rax + rdi*4]', '5ca1942 4801c1 add rcx, rax', '5ca1945 ffe1 jmp rcx', '5ca1989 31c0 xor eax, eax', '5c9018d e89e170100 call 0x5ca1930', '5c90192 eb19 jmp 0x5c901ad', '5c901ad 3c0c cmp al, 0xc', '5c901af 0f858e000000 jne 0x5c90243', 'rejected dot -> slash mutation 803e2f7402', 'rustc 1.95.0 (59807616e 2026-04-14)', 'base called `Result::unwrap_err()` on an `Ok` value: ()', 'running 10 tests', 'test tests::empty_and_root_paths_follow_recursive_early_return ... ok', 'test tests::errors_other_than_not_found_do_not_trigger_parent_creation ... ok', 'test tests::every_nonzero_option_byte_enables_parent_creation ... ok', 'test tests::existing_directory_is_accepted_only_in_recursive_mode ... ok', 'test tests::existing_non_directory_preserves_already_exists_error ... ok', 'test tests::interior_dot_and_repeated_separators_trim_from_parent_view ... ok', 'test tests::nul_is_rejected_before_filesystem_access ... ok', 'test tests::recursive_mode_creates_missing_parents_and_leaf ... ok', 'test tests::trailing_dot_does_not_add_a_missing_directory_to_replay ... ok', 'test tests::zero_mode_makes_only_one_attempt ... ok', '', 'test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.36s', '', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")

BASE = "a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277"
SRC = Path("src/node115-recursive-directory-create/lib.rs")
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #115", SHA, "base", BASE)
print("capstone", cs.__version__, "pyelftools", elftools.__version__)
stream = TARGET.open("rb")
assert hashlib.sha256(stream.read()).hexdigest() == SHA
elf = ELFFile(stream)
frame = elf.get_section_by_name(".eh_frame")
origin = frame["sh_addr"]
cfi = CallFrameInfo(io.BytesIO(frame.data()), frame.data_size, origin,
                    DWARFStructs(True, 32, 8), True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    stream.seek(next(elf.address_offsets(va, size)))
    return stream.read(size)


ins = {}
for fde, start, end in [
    (0x13ccc08, 0x5c8f4c0, 0x5c902df),
    (0xfe3448, 0x5cab560, 0x5cab971),
    (0xfe1ffc, 0x5c8e8c0, 0x5c8eb16),
    (0xfe1fd8, 0x5c8e790, 0x5c8e8b3),
    (0xfe28a4, 0x5ca1930, 0x5ca19b9),
]:
    h = cfi._parse_entry_at(fde - origin).header
    assert (h.initial_location, h.address_range) == (start, end - start)
    body = {i.address: i for i in md.disasm(read(start, end-start), start)}
    assert sum(i.size for i in body.values()) == end-start
    for i in body.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in body
    ins.update(body)
    print(f"FDE {fde:x} [{start:x},{end:x}) {len(body)} instructions")

slots = {0x64e0938: 0x5cab560, 0x64e09b0: 0x5c8e8c0, 0x64ec690: "mkdir"}
rela = elf.get_section_by_name(".rela.dyn")
symbols = elf.get_section(rela["sh_link"])
found = {}
for offset, info, addend in struct.iter_unpack("<QQq", rela.data()):
    if offset in slots:
        if info == 8:
            found[offset] = addend
        else:
            assert info & 0xffffffff == 6
            found[offset] = symbols.get_symbol(info >> 32).name
assert found == slots
for va, expected in [
    (0x5c8f750, 0x64e0938), (0x5c8f766, 0x64e09b0),
    (0x5c8ff30, 0x64e0938), (0x5c8ff4a, 0x64e09b0),
    (0x5c8faa2, 0x64ec690), (0x5c90129, 0x64ec690),
]:
    i = ins[va]
    assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    slot = va + i.size + i.disp
    assert slot == expected
    dest = found[slot]
    print(f"{va:x} call [{slot:x}] ->", hex(dest) if isinstance(dest, int) else dest)

for va, target in [
    (0x5cab5f4, 0x5c8e790), (0x5c8e9a6, 0x5c8e790),
    (0x5c8fb14, 0x5ca1930), (0x5c9018d, 0x5ca1930),
]:
    i = ins[va]
    assert i.mnemonic == "call" and i.operands[0].imm == target

for va, mnemonic, target in [
    (0x5c8e82a, "je", 0x5c8e868), (0x5c8e830, "je", 0x5c8e861),
    (0x5cab633, "je", 0x5cab5d0), (0x5c8e9d3, "ja", 0x5c8e9a0),
    (0x5c8fb6a, "jne", 0x5c8f710), (0x5c901af, "jne", 0x5c90243),
]:
    assert ins[va].mnemonic == mnemonic and ins[va].operands[0].imm == target

table = 0x948920
leaf = table + struct.unpack("<i", read(table + 4, 4))[0]
assert ins[leaf].mnemonic == "xor" and ins[leaf].op_str in ("eax, eax", "al, al")
assert ins[leaf + ins[leaf].size].mnemonic == "ret"
print("errno 2 leaf", hex(leaf))
for lo, hi in [
    (0x5c8e7ff, 0x5c8e807), (0x5c8e825, 0x5c8e830), (0x5c8e861, 0x5c8e86e),
    (0x5cab5f4, 0x5cab5f4), (0x5cab61d, 0x5cab633), (0x5c8e9a6, 0x5c8e9d3),
    (0x5c8f73d, 0x5c8f76c), (0x5c8f792, 0x5c8f7a1), (0x5c8f96e, 0x5c8f975),
    (0x5c8fb14, 0x5c8fb19), (0x5c8fb34, 0x5c8fb6a), (0x5c8feae, 0x5c8fec9),
    (0x5c8ffe0, 0x5c8ffee), (0x5ca1930, 0x5ca1945), (leaf, leaf),
    (0x5c9018d, 0x5c90192), (0x5c901ad, 0x5c901af),
]:
    for va, i in ins.items():
        if lo <= va <= hi:
            print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def dot_edge(data):
    cmp, branch = md.disasm(data, 0x5c8e861)
    return (cmp.mnemonic == "cmp" and cmp.op_str == "byte ptr [rsi], 0x2e"
            and branch.mnemonic == "je" and branch.operands[0].imm == 0x5c8e868)


edge = bytearray(read(0x5c8e861, 5))
assert dot_edge(edge)
edge[2] ^= 1
assert not dot_edge(edge)
print("rejected dot -> slash mutation", edge.hex())

print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    env = dict(os.environ, TMPDIR=str(Path(tmp).resolve()))
    old = subprocess.check_output(["git", "show", f"{BASE}:{SRC}"], text=True)
    marker = "#[cfg(test)]"
    case = Path(tmp) / "base.rs"
    case.write_text(old.split(marker)[0] + marker + SRC.read_text().split(marker)[1])
    exe = Path(tmp) / "base"
    subprocess.run(["rustc", "+1.95.0", "--edition", "2021", "--test", case,
                    "-o", exe], check=True, env=env)
    run = subprocess.run([exe, "trailing_dot"], capture_output=True, text=True, env=env)
    assert run.returncode == 101 and "on an `Ok` value" in run.stdout
    print("base", next(line for line in run.stdout.splitlines() if "unwrap_err" in line))
    run = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
                          "--manifest-path", SRC.with_name("Cargo.toml"), "--target-dir", tmp,
                          "--", "--test-threads=1"], env=env, check=True, text=True,
                         stdout=subprocess.PIPE)
    assert "trailing_dot_does_not_add_a_missing_directory_to_replay ... ok" in run.stdout
    print(run.stdout.strip())
