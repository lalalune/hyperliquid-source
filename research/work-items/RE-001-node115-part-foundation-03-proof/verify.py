"""From repository root. Read the ELF as data only. Run independent Rust."""
import gzip
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_LOG_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'FDE 1159700 2923da0..2923ee1 bytes=321 ins=92 direct-jumps=11', 'FDE 10bf5ac 1e29f50..1e2a28d bytes=829 ins=210 direct-jumps=34', 'FDE cec1b8 1dbe700..1dbe82f bytes=303 ins=85 direct-jumps=18', 'FDE ce9400 1d77cf0..1d77df0 bytes=256 ins=70 direct-jumps=14', 'FDE 10aec4c 1d75420..1d75486 bytes=102 ins=29 direct-jumps=1', 'FDE fdf984 5c56920..5c569d8 bytes=184 ins=54 direct-jumps=5', 'FDE ce907c 1d75ea0..1d761e2 bytes=834 ins=206 direct-jumps=42', '2923daf e89c6150ff call 0x1e29f50', '1e2a00f c644243801 mov byte ptr [rsp + 0x38], 1', '1e2a081 e87a46f9ff call 0x1dbe700', '1e2a08b 7430 je 0x1e2a0bd', '1e2a099 e842d2f4ff call 0x1d772e0', '1e2a0bd 4c8b7c2448 mov r15, qword ptr [rsp + 0x48]', '1e2a0cf 48bd0000000000000080 movabs rbp, 0x8000000000000000', '1e2a0ec 4989ec mov r12, rbp', '1e2a127 4989ec mov r12, rbp', '1e2a147 e8a4dbf4ff call 0x1d77cf0', '1e2a14c 4939ec cmp r12, rbp', '1e2a14f 7429 je 0x1e2a17a', '1e2a17d 741b je 0x1e2a19a', '1e2a185 e8f649f8ff call 0x1daeb80', '1e2a19a 4c89f8 mov rax, r15', '1e2a19d eb1d jmp 0x1e2a1bc', '1e2a1c2 e8c9e1ec00 call 0x2cf8390', '1dbe725 49b80026000001000000 movabs r8, 0x100002600', '1dbe73c 4d0fa3d8 bt r8, r11', '1dbe742 48894728 mov qword ptr [rdi + 0x28], rax', '1dbe756 48c744240802000000 mov qword ptr [rsp + 8], 2', '1dbe767 e8b46cfbff call 0x1d75420', '1dbe77d 4183fb5d cmp r11d, 0x5d', '1dbe78d 740a je 0x1dbe799', '1dbe78f c6460800 mov byte ptr [rsi + 8], 0', '1dbe799 4180fb2c cmp r11b, 0x2c', '1dbe79d 756a jne 0x1dbe809', '1dbe7a7 48894728 mov qword ptr [rdi + 0x28], rax', '1dbe7ae 7330 jae 0x1dbe7e0', '1dbe7c6 490fa3f0 bt r8, rsi', '1dbe7cc 48894728 mov qword ptr [rdi + 0x28], rax', '1dbe7e0 48c744240805000000 mov qword ptr [rsp + 8], 5', '1dbe7ee e974ffffff jmp 0x1dbe767', '1dbe7f3 83fe5d cmp esi, 0x5d', '1dbe7f6 741f je 0x1dbe817', '1dbe809 48c744240807000000 mov qword ptr [rsp + 8], 7', '1dbe812 e948ffffff jmp 0x1dbe75f', '1dbe817 48c744240815000000 mov qword ptr [rsp + 8], 0x15', '1dbe820 ebc7 jmp 0x1dbe7e9', '1d77cff 733d jae 0x1d77d3e', '1d77d3e 48c7042402000000 mov qword ptr [rsp], 2', '1d77d49 e8d2d6ffff call 0x1d75420', '1d77d9e 4183f95d cmp r9d, 0x5d', '1d77da2 752a jne 0x1d77dce', '1d77da9 48894728 mov qword ptr [rdi + 0x28], rax', '1d77dad 31c0 xor eax, eax', '1d77dce 48c7042416000000 mov qword ptr [rsp], 0x16', '1d77dd9 e842d6ffff call 0x1d75420', '1d75427 488b5728 mov rdx, qword ptr [rdi + 0x28]', '1d75431 48ffc2 inc rdx', '1d75438 488b7720 mov rsi, qword ptr [rdi + 0x20]', '1d7543c 4839f2 cmp rdx, rsi', '1d7543f 480f43d6 cmovae rdx, rsi', '1d75446 e8d514ee03 call 0x5c56920', '5c5692e 4839f2 cmp rdx, rsi', '5c56936 488d141f lea rdx, [rdi + rbx]', '1d75ec3 83f82e cmp eax, 0x2e', '1d75ecc 83f845 cmp eax, 0x45', '1d75ed1 83f865 cmp eax, 0x65', 'rejected trailing code mutation 48c744240807000000', 'rustc 1.95.0 (59807616e 2026-04-14)', 'src/node115-nonce-text/src/lib.rs 7359fc9db5981cfc727569e4b4045e59ea974ff5c435ea0775d63ddc445ef438', 'src/node115-nonce-text/tests/sequence.rs 0706fecee00d18d62c66a2b1a3ad5d859f41c0576c631c086a601e5853161663', 'src/node115-nonce-text/Cargo.lock 09bbe8390f87308004717a6ba2eb5221b4219f85f88c985d398e774861698f18', '', 'running 1 test', 'test tests::pre_source_resource_arithmetic ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 3 tests', 'test canonical_decimal_u64_boundaries_and_trailing_input_preservation ... ok', 'test mode_zero_depth_gates_trigger_only_after_opening_bracket ... ok', 'test strict_ordering_and_syntax_precedence_over_ordering ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 2 tests', 'test all_bytes_after_space_and_after_comma ... ok', 'test sequence_errors_precede_close_and_ordering ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'legacy input 4d03410b0233bd5fd71e83f0e9dddfbb51a6b08858593d7cec87d5ad6692ec5b output a7689b94fc2171b591ad1f609af2f16d1585c3ba26d957b7c272c4068c8e86d3 exact rows=71175']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
crate = Path("src/node115-nonce-text")
sha = lambda data: hashlib.sha256(data).hexdigest()
digest = sha(target.read_bytes())
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
with target.open("rb") as f:
    elf = ELFFile(f)
    eh = elf.get_section_by_name(".eh_frame")
    text = elf.get_section_by_name(".text")
    frame = eh.data()
    for fde, start, end in [
        (0x1159700, 0x2923da0, 0x2923ee1),
        (0x10bf5ac, 0x1e29f50, 0x1e2a28d),
        (0xcec1b8, 0x1dbe700, 0x1dbe82f),
        (0xce9400, 0x1d77cf0, 0x1d77df0),
        (0x10aec4c, 0x1d75420, 0x1d75486),
        (0xfdf984, 0x5c56920, 0x5c569d8),
        (0xce907c, 0x1d75ea0, 0x1d761e2),
    ]:
        off = fde - eh["sh_addr"]
        length, back, delta, size = struct.unpack_from("<IIiI", frame, off)
        cie = off + 4 - back
        # Known zR and zPLR CIEs, R = pcrel | sdata4.
        assert frame[cie+4:cie+17].hex() == "00000000017a5200017810011b" or (
            frame[cie+4:cie+19].hex() == "00000000017a504c5200017810079b"
            and frame[cie+24] == 0x1b)
        assert length >= 12 and fde+8+delta == start and start+size == end
        f.seek(text["sh_offset"] + start - text["sh_addr"])
        ins = list(md.disasm(f.read(size), start))
        assert sum(i.size for i in ins) == size
        local = {i.address for i in ins}
        jumps = [i for i in ins if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
        assert all(i.operands[0].imm in local for i in jumps)
        print(f"FDE {fde:x} {start:x}..{end:x} bytes={size} ins={len(ins)} direct-jumps={len(jumps)}")
        ops.update((i.address, i) for i in ins)

# Selected edges, operand sources and stores, in ELF VA coordinates.
expected = """
2923daf call 0x1e29f50
1e2a00f mov byte ptr [rsp + 0x38], 1
1e2a081 call 0x1dbe700
1e2a08b je 0x1e2a0bd
1e2a099 call 0x1d772e0
1e2a0bd mov r15, qword ptr [rsp + 0x48]
1e2a0cf movabs rbp, 0x8000000000000000
1e2a0ec mov r12, rbp
1e2a127 mov r12, rbp
1e2a147 call 0x1d77cf0
1e2a14c cmp r12, rbp
1e2a14f je 0x1e2a17a
1e2a17d je 0x1e2a19a
1e2a185 call 0x1daeb80
1e2a19a mov rax, r15
1e2a19d jmp 0x1e2a1bc
1e2a1c2 call 0x2cf8390
1dbe725 movabs r8, 0x100002600
1dbe73c bt r8, r11
1dbe742 mov qword ptr [rdi + 0x28], rax
1dbe756 mov qword ptr [rsp + 8], 2
1dbe767 call 0x1d75420
1dbe77d cmp r11d, 0x5d
1dbe78d je 0x1dbe799
1dbe78f mov byte ptr [rsi + 8], 0
1dbe799 cmp r11b, 0x2c
1dbe79d jne 0x1dbe809
1dbe7a7 mov qword ptr [rdi + 0x28], rax
1dbe7ae jae 0x1dbe7e0
1dbe7c6 bt r8, rsi
1dbe7cc mov qword ptr [rdi + 0x28], rax
1dbe7e0 mov qword ptr [rsp + 8], 5
1dbe7ee jmp 0x1dbe767
1dbe7f3 cmp esi, 0x5d
1dbe7f6 je 0x1dbe817
1dbe809 mov qword ptr [rsp + 8], 7
1dbe812 jmp 0x1dbe75f
1dbe817 mov qword ptr [rsp + 8], 0x15
1dbe820 jmp 0x1dbe7e9
1d77cff jae 0x1d77d3e
1d77d3e mov qword ptr [rsp], 2
1d77d49 call 0x1d75420
1d77d9e cmp r9d, 0x5d
1d77da2 jne 0x1d77dce
1d77da9 mov qword ptr [rdi + 0x28], rax
1d77dad xor eax, eax
1d77dce mov qword ptr [rsp], 0x16
1d77dd9 call 0x1d75420
1d75427 mov rdx, qword ptr [rdi + 0x28]
1d75431 inc rdx
1d75438 mov rsi, qword ptr [rdi + 0x20]
1d7543c cmp rdx, rsi
1d7543f cmovae rdx, rsi
1d75446 call 0x5c56920
5c5692e cmp rdx, rsi
5c56936 lea rdx, [rdi + rbx]
1d75ec3 cmp eax, 0x2e
1d75ecc cmp eax, 0x45
1d75ed1 cmp eax, 0x65
"""
def matches(i, want):
    return i.mnemonic + " " + i.op_str == want


checks = {}
for line in expected.strip().splitlines():
    addr, want = line.split(" ", 1)
    i = ops[int(addr, 16)]
    got = i.mnemonic + " " + i.op_str
    print(addr, i.bytes.hex(), got)
    checks[i.address] = want
    assert matches(i, want), (addr, got, want)

# Change the immediate in the actual decoded trailing-comma store.
def trailing_store(raw):
    i, = md.disasm(raw, 0x1dbe817)
    return matches(i, checks[i.address])

raw = bytes(ops[0x1dbe817].bytes)
bad = raw[:-4] + struct.pack("<I", 7)
assert trailing_store(raw) and not trailing_store(bad)
print("rejected trailing code mutation", bad.hex())

build = Path("work/foundation03")
args = ["--offline", "--locked", "--release", "-j2", "--manifest-path",
        str(crate / "Cargo.toml"), "--target-dir", str(build)]
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for path in [crate/"src/lib.rs", crate/"tests/sequence.rs", crate/"Cargo.lock"]:
    print(path, sha(path.read_bytes()))
subprocess.run(["cargo", "+1.95.0", "test", *args, "--", "--test-threads=1"], check=True)
subprocess.run(["cargo", "+1.95.0", "build", *args, "--bin", "nonce-text-client"], check=True)
prior = packet.parent / "RE-001-node115-nonce-text-rust"
data, want = [gzip.decompress((prior / (name+".tsv.gz")).read_bytes())
              for name in ("inputs", "expected")]
got = subprocess.check_output([build/"release/nonce-text-client"], input=data)
assert got == want and len(got.splitlines()) == 71175
print("legacy input", sha(data), "output", sha(got), "exact rows=71175")
