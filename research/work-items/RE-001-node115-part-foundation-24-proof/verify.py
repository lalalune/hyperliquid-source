"""Offline FDE, branch, relocation and Rust replay. Run from repository root."""
import hashlib
from pathlib import Path
import subprocess
import platform
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 foundation-24 Linux x86_64 3.12.3 5.0.7 0.32', 'artifacts/node/115/hl-node a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'research/work-items/RE-009-sponge-permutation-115/inputs.txt c4e979ee94b7b04988c0da03241a6bc17103a918e54c9929b06770f1c0564211', 'research/work-items/RE-009-sponge-permutation-115/expected.txt 93bc22dc6cf99ded2d2302b917aad4e3fe2a4fd79d499936f478efcfcb6d30b9', 'src/node115-sponge-permutation/lib.rs 5235abbcd80cc6eb2d9c51c60016d6a0423a135e233af79db83455788061c094', 'src/node115-sponge-permutation/tests/node115.rs 7c7ab9e96a99bca69ea0ed3f60ec07bd73a5da1fc32834e06b927167b50a4359', 'src/node115-sponge-permutation/Cargo.toml bc764d3c18298d070f60c20ebd0406c8f80ea265decced72205c14f387acb190', 'src/node115-sponge-permutation/Cargo.lock 94747609259f1cef319abd96cb6bd73e7a096f24c2ced4d6a0a0cfb6f9131620', '$ readelf --version', 'GNU readelf (GNU Binutils for Ubuntu) 2.42', '$ readelf -wf artifacts/node/115/hl-node', '$ readelf -rW artifacts/node/115/hl-node', '0065b308 0000000000000040 002c4be0 FDE cie=0039672c pc=0000000004e36af0..0000000004e36d11', '0x4e35af0 dc785c2a55cef5ee25ba918f5c540dc0aef80377129e1b12bba63aee7cd1d61f 111 instructions 7 internal branches', '0033e6cc 0000000000000048 0033e6d0 FDE cie=00000000 pc=0000000005cda910..0000000005cdad3a', '0x5cd9910 e24dbc47639c217bb45897e746eb069fe9e323e4098cd53fda92d4b95afb390f 269 instructions 44 internal branches', '0033e680 0000000000000048 0033e684 FDE cie=00000000 pc=0000000005cda380..0000000005cda902', '0x5cd9380 15d45b717ea70b1633e3d7972ca6a4dcc1240cc9e0518cfbfcbff4efc11838e8 354 instructions 1 internal branches', '4e36bf7 ff154b956a01             call qword ptr [rip + 0x16a954b]', '00000000064e0148  0000000000000008 R_X86_64_RELATIVE                         5cda910', '5cda937 ff1533228100             call qword ptr [rip + 0x812233]', '00000000064ecb70  0000000000000008 R_X86_64_RELATIVE                         5cda380', '5cda9d3 ff1597218100             call qword ptr [rip + 0x812197]', '00000000064ecb70  0000000000000008 R_X86_64_RELATIVE                         5cda380', '5cdad34 ff150e4b8000             call qword ptr [rip + 0x804b0e]', '00000000064df848  0000000000000008 R_X86_64_RELATIVE                         1681e40', '4e36bd9 48c78424f000000088000000 mov qword ptr [rsp + 0xf0], 0x88', '4e36be5 66c78424f80000000100     mov word ptr [rsp + 0xf8], 1', '4e36bef 488d7c2420               lea rdi, [rsp + 0x20]', '5cda924 80bfd900000000           cmp byte ptr [rdi + 0xd9], 0', '5cda92b 742d                     je 0x5cda95a', '5cda92d c683d900000000           mov byte ptr [rbx + 0xd9], 0', '5cda93d 48c783c800000000000000   mov qword ptr [rbx + 0xc8], 0', '5cda948 4c8babd0000000           mov r13, qword ptr [rbx + 0xd0]', '5cda953 4d39ec                   cmp r12, r13', '5cda956 722d                     jb 0x5cda985', '5cda95a 488bbbc8000000           mov rdi, qword ptr [rbx + 0xc8]', '5cda961 4c8babd0000000           mov r13, qword ptr [rbx + 0xd0]', '5cda968 4929fd                   sub r13, rdi', '5cda96b 0f82bc030000             jb 0x5cdad2d', '5cda971 4d39ec                   cmp r12, r13', '5cda974 734f                     jae 0x5cda9c5', '5cda9d9 4c01ed                   add rbp, r13', '5cda9dc 4d29ef                   sub r15, r13', '5cda9eb 4d39ef                   cmp r15, r13', '5cda9ee 0f82ef010000             jb 0x5cdabe3', '5cdaa27 4d85ed                   test r13, r13', '5cdaa2a 74a4                     je 0x5cda9d0', '5cdaa6e 0f57d0                   xorps xmm2, xmm0', '5cdab94 46310c07                 xor dword ptr [rdi + r8], r9d', '5cdabc4 40303c02                 xor byte ptr [rdx + rax], dil', '5cdac40 0f57d0                   xorps xmm2, xmm0', '5cdac84 46310c01                 xor dword ptr [rcx + r8], r9d', '5cdaca5 44300402                 xor byte ptr [rdx + rax], r8b', '5cdacb1 4901ff                   add r15, rdi', '5cdacb4 4c89bbc8000000           mov qword ptr [rbx + 0xc8], r15', '5cdacc9 c3                       ret', '5cda821 0f8539fcffff             jne 0x5cda460', '5cda901 c3                       ret', '5cda974 774f                     ja 0x5cda9c5', 'rejected corrupt caller: exact-fill edge changed', '$ rustc +1.95.0 -Vv', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', '', '$ cargo +1.95.0 test --locked --offline -j2 --target-dir work/24build --manifest-path src/node115-sponge-permutation/Cargo.toml', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.01s', '     Running unittests lib.rs (work/24build/debug/deps/node115_sponge_permutation-26c4c4f727b77e19)', '     Running tests/adversarial.rs (work/24build/debug/deps/adversarial-3c3d3f19b4c7c46f)', '     Running tests/node115.rs (work/24build/debug/deps/node115-ee9ab754f8b2ebbd)', '   Doc-tests node115_sponge_permutation', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 3 tests', 'test determinism_and_all_ones_boundary ... ok', 'test zero_state_matches_nist_fips202_keccak_f1600_and_second_application_differs ... ok', 'test single_bit_flip_in_every_lane_diffuses_across_state ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '', 'running 4 tests', 'test reject_invalid_offset_before_writing ... ok', 'test two_blocks_and_a_tail_in_one_call ... ok', 'test full_state_matches_frozen_node115_vectors ... ok', 'test update_at_every_split_and_after_squeeze ... ok', '', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.37s', '', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise RuntimeError("checks require assertions")

target = Path("artifacts/node/115/hl-node")
src = Path("src/node115-sponge-permutation")
gold = Path("research/work-items/RE-009-sponge-permutation-115")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(path):
    result = hashlib.sha256(path.read_bytes()).hexdigest()
    print(path, result)
    return result


def run(*args):
    print("$", *args, flush=True)
    return subprocess.check_output(args, text=True)


print("RE-001 #3906 foundation-24", platform.system(), platform.machine(),
      platform.python_version(), cs.__version__, elftools.__version__)
assert digest(target) == sha
assert digest(gold / "inputs.txt") == "c4e979ee94b7b04988c0da03241a6bc17103a918e54c9929b06770f1c0564211"
assert digest(gold / "expected.txt") == "93bc22dc6cf99ded2d2302b917aad4e3fe2a4fd79d499936f478efcfcb6d30b9"
for name in ["lib.rs", "tests/node115.rs", "Cargo.toml", "Cargo.lock"]:
    digest(src / name)

print(run("readelf", "--version").splitlines()[0])
frames = run("readelf", "-wf", str(target)).splitlines()
relocs = run("readelf", "-rW", str(target)).splitlines()
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
code = {}
with target.open("rb") as stream:
    section = ELFFile(stream).get_section_by_name(".text")
    for start, end in [(0x4e36af0, 0x4e36d11), (0x5cda910, 0x5cdad3a),
                       (0x5cda380, 0x5cda902)]:
        match, = [line for line in frames if " FDE " in line and
                  line.endswith(f"pc={start:016x}..{end:016x}")]
        print(match)
        assert section["sh_addr"] <= start < end <= section["sh_addr"] + section["sh_size"]
        offset = start - section["sh_addr"] + section["sh_offset"]
        stream.seek(offset)
        data = stream.read(end - start)
        body = {i.address: i for i in decoder.disasm(data, start)}
        assert sum(i.size for i in body.values()) == len(data)
        jumps = [i for i in body.values() if i.group(cs.CS_GRP_JUMP)]
        for i in jumps:
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in body
            if i.mnemonic != "jmp":
                assert i.address + i.size in body
        print(hex(offset), hashlib.sha256(data).hexdigest(), len(body), "instructions",
              len(jumps), "internal branches")
        code.update(body)


def show(i):
    print(f"{i.address:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())


for addr, dest in [(0x4e36bf7, 0x5cda910), (0x5cda937, 0x5cda380),
                   (0x5cda9d3, 0x5cda380), (0x5cdad34, 0x1681e40)]:
    i = code[addr]
    assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    slot = addr + i.size + i.disp
    line, = [r for r in relocs if r.startswith(f"{slot:016x} ")]
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]
    show(i)
    print(line)

for addr in [0x4e36bd9, 0x4e36be5, 0x4e36bef, 0x5cda924, 0x5cda92b,
             0x5cda92d, 0x5cda93d, 0x5cda948, 0x5cda953, 0x5cda956,
             0x5cda95a, 0x5cda961, 0x5cda968, 0x5cda96b, 0x5cda971,
             0x5cda974, 0x5cda9d9, 0x5cda9dc, 0x5cda9eb, 0x5cda9ee,
             0x5cdaa27, 0x5cdaa2a, 0x5cdaa6e, 0x5cdab94, 0x5cdabc4,
             0x5cdac40, 0x5cdac84, 0x5cdaca5, 0x5cdacb1, 0x5cdacb4,
             0x5cdacc9, 0x5cda821, 0x5cda901]:
    show(code[addr])


def check_fill(insn):
    if (insn.mnemonic, insn.op_str) != ("jae", "0x5cda9c5"):
        raise ValueError("exact-fill edge changed")


branch = code[0x5cda974]
check_fill(branch)
bad = bytearray(branch.bytes)
assert bad[0] == 0x73
bad[0] = 0x77
mutant, = decoder.disasm(bad, branch.address)
show(mutant)
try:
    check_fill(mutant)
except ValueError as error:
    print("rejected corrupt caller:", error)
else:
    raise AssertionError("strict comparison escaped")

print(run("rustc", "+1.95.0", "-Vv"))
print(run("cargo", "+1.95.0", "test", "--locked", "--offline", "-j2",
          "--target-dir", "work/24build", "--manifest-path", str(src / "Cargo.toml")).rstrip())
