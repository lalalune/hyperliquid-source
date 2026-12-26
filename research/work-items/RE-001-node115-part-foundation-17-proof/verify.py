"""Run from checkout root. Only the independent Rust test driver is executed."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# FDE address, start, exclusive end, unmasked .text digest
frames = [
    (0xcbebd8, 0x1627430, 0x1627af5, "b0d96d106489da3b8e1ac32bde6d1c218cd99589c94ac30194a3e4811a2bb5c5"),
    (0xcbec24, 0x1627b00, 0x1627bdb, "8d85dfb8ace615b3f9d93ffbbe5145e59dfd02c1282bcd7bb191babd2acff4d1"),
    (0xcbec3c, 0x1627be0, 0x1627c66, "8731a5cf91c94d5a45e9aa6ff066a0bcde666c27db8dd7642a7d8b0e17300d08"),
    (0xcbede8, 0x1628dd0, 0x1628f50, "b3af1752a511c6afcf46a5b146f78f64ab09e404c84f6f3609e298e0847180ba"),
]
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def check_arm(body):
    instructions = {i.address: i for i in md.disasm(body, 0x1627430)}
    pending = [0x16278e2]
    seen = set()
    calls = {}
    returns = []
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = instructions[pc]
        after = pc + i.size
        if i.mnemonic == "ret":
            returns.append(pc)
            continue
        if i.group(CS_GRP_JUMP):
            pending.append(i.operands[0].imm)
        if i.mnemonic != "jmp":
            pending.append(after)
        if i.mnemonic == "call":
            if pc == 0x1627922:
                assert i.bytes[:2] == b"\xff\x15"
                calls[pc] = after + i.disp
            else:
                calls[pc] = i.operands[0].imm
    if calls != {0x1627922: 0x64e1b50, 0x1627934: 0x1627b00, 0x16279f2: 0x1627be0}:
        raise ValueError("unexpected ISO arm calls")
    assert returns == [0x1627a4d]
    for pc in sorted(seen):
        i = instructions[pc]
        print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def static():
    with target.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
        print(digest, "capstone", capstone.__version__, "elftools", elftools.__version__)
        elf = ELFFile(stream)

        def read(va, size):
            stream.seek(next(elf.address_offsets(va, size)))
            b = stream.read(size)
            assert len(b) == size
            return b

        # zR CIE with DW_EH_PE_pcrel | DW_EH_PE_sdata4
        assert read(0xca6ed8, 17).hex() == "1400000000000000017a5200017810011b"
        for fde, start, end, sha in frames:
            length, cie, rel, size = struct.unpack("<IIiI", read(fde, 16))
            assert length >= 12 and fde + 4 - cie == 0xca6ed8
            assert fde + 8 + rel == start and start + size == end
            body = read(start, size)
            assert hashlib.sha256(body).hexdigest() == sha
            ins = list(md.disasm(body, start))
            assert sum(i.size for i in ins) == size
            print(f"FDE {fde:x} [{start:x},{end:x}) instructions={len(ins)}")
            if start == 0x1627430:
                check_arm(body)
                bad = bytearray(body)
                bad[0x1627924 - start] ^= 8
                try:
                    check_arm(bytes(bad))
                except ValueError as error:
                    assert str(error) == "unexpected ISO arm calls"
                    print("rejected corrupted call displacement (+/-8)")
                else:
                    raise AssertionError("accepted corrupt xref")
            else:
                for i in ins:
                    if start != 0x1628dd0 or i.mnemonic in ("lea", "cmp", "imul", "bt", "jo") and (
                            "rip" in i.op_str or "rdi" in i.op_str or i.mnemonic != "lea"):
                        print(f"{i.address:x} {i.mnemonic} {i.op_str}".rstrip())
        relas = elf.get_section_by_name(".rela.dyn").data()
        assert [(info, add) for addr, info, add in struct.iter_unpack("<QQq", relas)
                if addr == 0x64e1b50] == [(8, 0x1628dd0)]
        print("64e1b50 R_X86_64_RELATIVE -> 1628dd0")
        return read(0x46be3b, 400), read(0x46b995, 733)


def vectors(flags, offsets):
    # Translate the constructor, then both predicates, using target tables.
    for iso in range(-200, 200):
        f = flags[iso % 400]
        anchor = f & 7
        if anchor < 3:
            anchor += 7
        for week in range(1, 53 + ((0x406 >> f) & 1)):
            for wd in range(7):
                year = iso
                n = 7 * week + wd - anchor
                if n <= 0:
                    year -= 1
                    n += 366 - (flags[year % 400] >> 3)
                elif n > 366 - (f >> 3):
                    year += 1
                    n -= 366 - (f >> 3)
                packed = (year << 13) | (n << 4) | flags[year % 400]
                idx = (packed >> 3) & 1023
                md_word = idx + offsets[idx]
                d = n + (packed & 7)
                d -= 7 * ((d * 0x2493) >> 16)
                assert d == wd
                sun = ((n + 12 - (d if d >= 6 else d + 7)) * 0x4925) >> 17
                mon = ((n + 6 - d) * 0x2493) >> 16
                yield f"{iso} {week} {wd} {packed} {year} {md_word >> 6} {(md_word >> 1) & 31} {n} {sun} {mon}\n"


tables = static()
Path("work").mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libnode115_iso_week_date.rlib"
    exe = Path(tmp) / "check"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    subprocess.run(rust + ["--crate-name=node115_iso_week_date", "--crate-type=lib",
                           "src/node115-iso-week-date/src/lib.rs", "-o", lib], check=True)
    subprocess.run(rust + [packet / "check.rs", "--extern", f"node115_iso_week_date={lib}",
                           "-o", exe], check=True)
    print("ISO years -200..199", flush=True)
    subprocess.run([exe], input="".join(vectors(*tables)), text=True, check=True)

EXPECTED_TESTS_EXACT = ['test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test final_week_uses_flags_of_the_adjusted_year ... ok', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test split_year_requires_nonnegative_civil_year ... ok', 'test priority_and_rollover ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', 'test year_range_refusal_and_i32_overflow_distinction ... ok', 'test rejects_invalid_week_zero_and_week_53_in_52_week_years ... ok', 'test cross_year_boundaries_and_packed_word_encoding ... ok', 'test weekday_from_monday_index_domain ... ok', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_EXACT else 'tests.txt'

EXPECTED_OFFLINE_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 elftools 0.32', 'FDE cbebd8 [1627430,1627af5) instructions=459', '16278e2 41bb01000000 mov r11d, 1', '16278e8 b800020000 mov eax, 0x200', '16278ed 4584d2 test r10b, r10b', '16278f0 0f843b010000 je 0x1627a31', '16278f6 837f5801 cmp dword ptr [rdi + 0x58], 1', '16278fa 0f8531010000 jne 0x1627a31', '1627900 0fb68fa0000000 movzx ecx, byte ptr [rdi + 0xa0]', '1627907 80f907 cmp cl, 7', '162790a 0f8421010000 je 0x1627a31', '1627910 410fb6c0 movzx eax, r8b', '1627914 4409c8 or eax, r9d', '1627917 4989fe mov r14, rdi', '162791a 8b775c mov esi, dword ptr [rdi + 0x5c]', '162791d 0fb6d1 movzx edx, cl', '1627920 89c7 mov edi, eax', '1627922 ff1528a2eb04 call qword ptr [rip + 0x4eba228]', '1627928 85c0 test eax, eax', '162792a 7451 je 0x162797d', '162792c 4189c4 mov r12d, eax', '162792f 4c89f7 mov rdi, r14', '1627932 89c6 mov esi, eax', '1627934 e8c7010000 call 0x1627b00', '1627939 89c1 mov ecx, eax', '162793b b800010000 mov eax, 0x100', '1627940 84c9 test cl, cl', '1627942 0f85a4000000 jne 0x16279ec', '1627948 e9c0000000 jmp 0x1627a0d', '162797d 4531e4 xor r12d, r12d', '1627980 31c0 xor eax, eax', '1627982 41bb01000000 mov r11d, 1', '1627988 e9a7000000 jmp 0x1627a34', '16279ec 4c89f7 mov rdi, r14', '16279ef 4489e6 mov esi, r12d', '16279f2 e8e9010000 call 0x1627be0', '16279f7 84c0 test al, al', '16279f9 0f84e3000000 je 0x1627ae2', '16279ff 49c1e420 shl r12, 0x20', '1627a03 b800010000 mov eax, 0x100', '1627a08 4531db xor r11d, r11d', '1627a0b eb27 jmp 0x1627a34', '1627a0d 4531e4 xor r12d, r12d', '1627a10 41bb01000000 mov r11d, 1', '1627a16 eb1c jmp 0x1627a34', '1627a31 4531e4 xor r12d, r12d', '1627a34 4d09dc or r12, r11', '1627a37 2500ff0000 and eax, 0xff00', '1627a3c 4c09e0 or rax, r12', '1627a3f 4883c418 add rsp, 0x18', '1627a43 5b pop rbx', '1627a44 415c pop r12', '1627a46 415d pop r13', '1627a48 415e pop r14', '1627a4a 415f pop r15', '1627a4c 5d pop rbp', '1627a4d c3 ret', '1627ae2 4531e4 xor r12d, r12d', '1627ae5 b800010000 mov eax, 0x100', '1627aea 41bb01000000 mov r11d, 1', '1627af0 e93fffffff jmp 0x1627a34', 'rejected corrupted call displacement (+/-8)', 'FDE cbec24 [1627b00,1627bdb) instructions=68', '1627b00 mov eax, esi', '1627b02 sar eax, 0xd', '1627b05 js 0x1627b7e', '1627b07 mov ecx, eax', '1627b09 imul r8, rcx, 0x51eb851f', '1627b10 shr r8, 0x25', '1627b14 imul ecx, r8d, 0x64', '1627b18 mov edx, eax', '1627b1a sub edx, ecx', '1627b1c mov r9d, 1', '1627b22 shr esi, 3', '1627b25 and esi, 0x3ff', '1627b2b cmp esi, 0x2dd', '1627b31 jae 0x1627b92', '1627b33 lea rcx, [rip - 0x11bc1a5]', '1627b3a movzx ecx, byte ptr [rsi + rcx]', '1627b3e cmp dword ptr [rdi + 0x10], 1', '1627b42 jne 0x1627b4d', '1627b44 cmp dword ptr [rdi + 0x14], eax', '1627b47 jne 0x1627bd8', '1627b4d mov r10d, dword ptr [rdi + 0x18]', '1627b51 mov r11d, r10d', '1627b54 or r11d, r9d', '1627b57 je 0x1627ba8', '1627b59 cmp dword ptr [rdi + 0x1c], r8d', '1627b5d sete r8b', '1627b61 xor eax, eax', '1627b63 test r9d, r9d', '1627b66 je 0x1627bd7', '1627b68 xor r10b, 1', '1627b6c or r10b, r8b', '1627b6f je 0x1627bd7', '1627b71 cmp dword ptr [rdi + 0x20], 1', '1627b75 jne 0x1627bb2', '1627b77 cmp dword ptr [rdi + 0x24], edx', '1627b7a jne 0x1627bd8', '1627b7c jmp 0x1627bb2', '1627b7e xor r9d, r9d', '1627b81 shr esi, 3', '1627b84 and esi, 0x3ff', '1627b8a cmp esi, 0x2dd', '1627b90 jb 0x1627b33', '1627b92 push rax', '1627b93 lea rdx, [rip + 0x4ddd7c6]', '1627b9a mov rdi, rsi', '1627b9d mov esi, 0x2dd', '1627ba2 call qword ptr [rip + 0x4eb7a78]', '1627ba8 test eax, eax', '1627baa jns 0x1627bd8', '1627bac cmp dword ptr [rdi + 0x20], 0', '1627bb0 jne 0x1627bd8', '1627bb2 add ecx, esi', '1627bb4 cmp dword ptr [rdi + 0x40], 1', '1627bb8 jne 0x1627bc4', '1627bba mov eax, ecx', '1627bbc shr eax, 6', '1627bbf cmp dword ptr [rdi + 0x44], eax', '1627bc2 jne 0x1627bd8', '1627bc4 mov al, 1', '1627bc6 cmp byte ptr [rdi + 0x68], 0', '1627bca je 0x1627bd7', '1627bcc shr ecx, 1', '1627bce and ecx, 0x1f', '1627bd1 cmp dword ptr [rdi + 0x6c], ecx', '1627bd4 sete al', '1627bd7 ret', '1627bd8 xor eax, eax', '1627bda ret', 'FDE cbec3c [1627be0,1627c66) instructions=45', '1627be0 mov eax, esi', '1627be2 shr eax, 4', '1627be5 and eax, 0x1ff', '1627bea and esi, 7', '1627bed add esi, eax', '1627bef imul ecx, esi, 0x2493', '1627bf5 shr ecx, 0x10', '1627bf8 lea edx, [rcx*8]', '1627bff sub ecx, edx', '1627c01 add ecx, esi', '1627c03 movzx esi, cx', '1627c06 lea edx, [rsi + 7]', '1627c09 cmp si, 6', '1627c0d cmovae edx, esi', '1627c10 cmp dword ptr [rdi + 0x60], 1', '1627c14 jne 0x1627c1b', '1627c16 cmp dword ptr [rdi + 0x64], eax', '1627c19 jne 0x1627c43', '1627c1b cmp dword ptr [rdi + 0x48], 1', '1627c1f jne 0x1627c46', '1627c21 neg edx', '1627c23 add edx, eax', '1627c25 add edx, 0xc', '1627c28 movsx edx, dx', '1627c2b imul edx, edx, 0x4925', '1627c31 mov esi, edx', '1627c33 shr esi, 0x1f', '1627c36 sar edx, 0x11', '1627c39 add edx, esi', '1627c3b movzx edx, dx', '1627c3e cmp dword ptr [rdi + 0x4c], edx', '1627c41 je 0x1627c46', '1627c43 xor eax, eax', '1627c45 ret', '1627c46 sub eax, ecx', '1627c48 add eax, 6', '1627c4b movzx eax, ax', '1627c4e imul eax, eax, 0x2493', '1627c54 shr eax, 0x10', '1627c57 cmp dword ptr [rdi + 0x54], eax', '1627c5a movzx eax, byte ptr [rdi + 0x50]', '1627c5e sete cl', '1627c61 xor al, 1', '1627c63 or al, cl', '1627c65 ret', 'FDE cbede8 [1628dd0,1628f50) instructions=103', '1628dd4 imul rcx, rax, 0x51eb851f', '1628de9 imul ecx, ecx, 0x190', '1628dfe lea r8, [rip - 0x11bcfca]', '1628e11 bt ecx, r9d', '1628e21 cmp r10d, ecx', '1628e3b cmp sil, 3', '1628e61 jo 0x1628f43', '1628e6a imul rsi, rdx, 0x51eb851f', '1628e7f imul esi, esi, 0x190', '1628e9d jo 0x1628f36', '1628ea6 imul r9, rsi, 0x51eb851f', '1628ebb imul r9d, r9d, 0x190', '1628eef lea edx, [rdi - 0x3ffff]', '1628ef5 cmp edx, 0xfff80002', '1628f04 cmp esi, 0xfffffe92', '1628f2b cmp ecx, 0x16e1', '1628f36 lea rdi, [rip + 0x4ddc513]', '1628f43 lea rdi, [rip + 0x4ddc4ee]', '64e1b50 R_X86_64_RELATIVE -> 1628dd0', 'ISO years -200..199', 'accepted=146097 rejected single-field conflicts=1168776']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.txt'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if tests_exact_mismatch((_packet / 'tests.txt').read_text().splitlines()):
        raise SystemExit('tests.txt exact mismatch')
    if offline_exact_mismatch((_packet / 'offline.txt').read_text().splitlines()):
        raise SystemExit('offline.txt exact mismatch')

_exact_packet_check()
