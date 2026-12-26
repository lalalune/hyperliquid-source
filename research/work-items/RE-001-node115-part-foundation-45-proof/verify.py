"""Static #115 memory schedule and differential test of independently compiled Rust."""
import hashlib
import io
import platform
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 x86_64 3.12.3 capstone 5.0.7 pyelftools 0.32', 'rustc 1.95.0 (59807616e 2026-04-14)', 'FDE 0x102c4f4 [0x632b660,0x632b7b0) 80 instructions', '632b6bf e8bc5fffff call 0x6321680', '632b6d5 e8a65fffff call 0x6321680', 'FDE 0x102bdd4 [0x6321680,0x632179d) 83 instructions', '632168b 4989f9 mov r9, rdi', '632168e 4889d7 mov rdi, rdx', '632169c 488b4618 mov rax, qword ptr [rsi + 0x18]', '63216a0 480fc8 bswap rax', '63216a3 498901 mov qword ptr [r9], rax', '63216a6 4c8b5610 mov r10, qword ptr [rsi + 0x10]', '63216aa 490fca bswap r10', '63216ad 4d895108 mov qword ptr [r9 + 8], r10', '63216b1 488b5e08 mov rbx, qword ptr [rsi + 8]', '63216b5 4989d8 mov r8, rbx', '63216b8 490fc8 bswap r8', '63216bb 4d894110 mov qword ptr [r9 + 0x10], r8', '63216bf 488b16 mov rdx, qword ptr [rsi]', '6321737 498911 mov qword ptr [r9], rdx', '632176b 49894108 mov qword ptr [r9 + 8], rax', '6321785 49894110 mov qword ptr [r9 + 0x10], rax', '632178f 49894118 mov qword ptr [r9 + 0x18], rax', '6321793 4885ff test rdi, rdi', '6321796 7402 je 0x632179a', '6321798 890f mov dword ptr [rdi], ecx', '632179c c3 ret', 'FDE 0x102d110 [0x6339d40,0x6339e90) 80 instructions', '6339d9f e8ac71ffff call 0x6330f50', '6339db5 e89671ffff call 0x6330f50', 'FDE 0x102c9e0 [0x6330f50,0x633106d) 83 instructions', '6330f5b 4989f9 mov r9, rdi', '6330f5e 4889d7 mov rdi, rdx', '6330f6c 488b4618 mov rax, qword ptr [rsi + 0x18]', '6330f70 480fc8 bswap rax', '6330f73 498901 mov qword ptr [r9], rax', '6330f76 4c8b5610 mov r10, qword ptr [rsi + 0x10]', '6330f7a 490fca bswap r10', '6330f7d 4d895108 mov qword ptr [r9 + 8], r10', '6330f81 488b5e08 mov rbx, qword ptr [rsi + 8]', '6330f85 4989d8 mov r8, rbx', '6330f88 490fc8 bswap r8', '6330f8b 4d894110 mov qword ptr [r9 + 0x10], r8', '6330f8f 488b16 mov rdx, qword ptr [rsi]', '6331007 498911 mov qword ptr [r9], rdx', '633103b 49894108 mov qword ptr [r9 + 8], rax', '6331055 49894110 mov qword ptr [r9 + 0x10], rax', '633105f 49894118 mov qword ptr [r9 + 0x18], rax', '6331063 4885ff test rdi, rdi', '6331066 7402 je 0x633106a', '6331068 890f mov dword ptr [rdi], ecx', '633106c c3 ret', 'in-place 1f1e1d1c1b1a19181716151413121110101112131415161718191a1b1c1d1e1f snapshot 1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100', 'full-buffer matches 14430 snapshot differences (null flag) 167 mutant mismatches 3324']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

EXPECTED_TESTS_LOG_EXACT = ['   Compiling node115-scalar-reduction v0.1.0 (/var/tmp/hl115/part-foundation-45/tree/src/node115-scalar-reduction)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 7.39s', '     Running unittests lib.rs (src/node115-scalar-reduction/target/debug/deps/node115_scalar_reduction-5f12ce6e44df9d12)', '', 'running 1 test', 'test tests::target_expression_boundaries_and_every_input_bit ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s', '', '     Running tests/adversarial.rs (src/node115-scalar-reduction/target/debug/deps/adversarial-bec7a61e89b697d8)', '', 'running 3 tests', 'test max_u256_reduces_by_exact_group_order ... ok', 'test exact_order_and_order_plus_one_reduce_with_overflow_flag ... ok', 'test zero_and_order_minus_one_do_not_overflow ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s', '', '     Running tests/overlap.rs (src/node115-scalar-reduction/target/debug/deps/overlap-010c8eb9f20aed55)', '', 'running 2 tests', 'test in_place_high_half_reads_back_low_half_stores ... ok', 'test invalid_ranges_leave_all_bytes_untouched ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_scalar_reduction', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Compiling node115-scalar-reduction v0.1.0 (/var/tmp/hl115/part-foundation-45/tree/src/node115-scalar-reduction)', '    Finished `release` profile [optimized] target(s) in 4.44s', '     Running unittests lib.rs (src/node115-scalar-reduction/target/release/deps/node115_scalar_reduction-ba2da4dd4074c01b)', '', 'running 1 test', 'test tests::target_expression_boundaries_and_every_input_bit ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '     Running tests/adversarial.rs (src/node115-scalar-reduction/target/release/deps/adversarial-00910bd714d37995)', '', 'running 3 tests', 'test exact_order_and_order_plus_one_reduce_with_overflow_flag ... ok', 'test max_u256_reduces_by_exact_group_order ... ok', 'test zero_and_order_minus_one_do_not_overflow ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '     Running tests/overlap.rs (src/node115-scalar-reduction/target/release/deps/overlap-6df834a79015c77e)', '', 'running 2 tests', 'test in_place_high_half_reads_back_low_half_stores ... ok', 'test invalid_ranges_leave_all_bytes_untouched ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', '', '   Doc-tests node115_scalar_reduction', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_LOG_EXACT else 'tests.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')
if tests_log_exact_mismatch(open(_exact_dir / 'tests.log').read().splitlines()):
    raise AssertionError('tests.log exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY = "5bfa12c91507b12120e2bab824f10448a08e0ec6b88ad40d60c4e4e10f6da9d2"
N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == SHA
elf = ELFFile(io.BytesIO(data))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("RE-001 #115", SHA, platform.machine(), platform.python_version(),
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())


def read(section, va, size):
    s = elf.get_section_by_name(section)
    delta = va - s["sh_addr"]
    assert 0 <= delta <= s["sh_size"] - size
    start = s["sh_offset"] + delta
    return data[start:start + size]


def frame(fde, va, size):
    length, back, rel, span = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    cie = fde + 4 - back
    # zR, DW_EH_PE_pcrel | DW_EH_PE_sdata4
    assert read(".eh_frame", cie, 17) == bytes.fromhex("1400000000000000017a5200017810011b")
    assert length >= 13 and fde + 8 + rel == va and span == size
    body = read(".text", va, size)
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == size
    print(f"FDE {fde:#x} [{va:#x},{va+size:#x}) {len(ins)} instructions")
    return body, ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def schedule(ins):
    events = []
    for i in ins:
        if i.mnemonic == "lea":
            continue
        for op in i.operands:
            if op.type == cs.x86.X86_OP_MEM:
                assert i.mnemonic == "mov" and not op.mem.index
                events.append((i.reg_name(op.mem.base), op.mem.disp, op.size, op.access))
    return events


for va, fde, caller, cfde in [
    (0x6321680, 0x102bdd4, 0x632b660, 0x102c4f4),
    (0x6330f50, 0x102c9e0, 0x6339d40, 0x102d110),
]:
    _, parent = frame(cfde, caller, 336)
    calls = [i for i in parent if i.mnemonic == "call" and
             i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm == va]
    assert [i.address - caller for i in calls] == [0x5f, 0x75]
    for i in calls:
        show(i)
    body, ins = frame(fde, va, 285)
    assert hashlib.sha256(body).hexdigest() == BODY and len(ins) == 83
    branches = [i for i in ins if i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL)
                or i.group(cs.CS_GRP_RET)]
    assert [i.mnemonic for i in branches] == ["je", "ret"]
    assert branches[0].operands[0].imm == ins[-3].address
    assert [i.mnemonic for i in ins[-6:]] == ["test", "je", "mov", "pop", "pop", "ret"]
    events = schedule(ins)
    assert events == [
        ("rsi", 24, 8, 1), ("r9", 0, 8, 2), ("rsi", 16, 8, 1),
        ("r9", 8, 8, 2), ("rsi", 8, 8, 1), ("r9", 16, 8, 2),
        ("rsi", 0, 8, 1), *[("r9", k, 8, 2) for k in range(0, 32, 8)],
        ("rdi", 0, 4, 2)]
    for i in ins:
        if i.mnemonic in ("mov", "bswap", "je", "test", "ret") and (
                "[" in i.op_str or i.address-va < 68 or i.address-va >= 275):
            show(i)


def model(buf, dst, flag, trace):
    # Prior packet proves arithmetic for any four loaded qwords. Reconstruct
    # those words from the evolving memory, including the preliminary stores.
    value = 0
    for j, (base, off, width, _) in enumerate(trace):
        if base == "rsi":
            word = buf[48 + off:48 + off + width][::-1]
            value |= int.from_bytes(word, "little") << (64 * (j // 2))
        elif base == "r9":
            chunk = word if j < 7 else (value % N).to_bytes(32, "little")[off:off+width]
            buf[dst+off:dst+off+width] = chunk
        elif flag != 255:
            buf[flag:flag+width] = (value >= N).to_bytes(width, "little")
    return buf


# Corrupt the displacement of the second temporary store, bypassing
# the digest check to exercise the semantic differential itself.
bad = bytearray(body)
assert bad[0x30] == 8
bad[0x30] = 9
mutated = schedule(md.disasm(bytes(bad), va))
assert mutated[3] == ("r9", 9, 8, 2)
cases = bytearray()
for x in [int.from_bytes(bytes(range(32)), "big"), 0, N-1, N, N+1, 2**256-1]:
    for dst in range(16, 81):
        for flag in [255, 0, *range(dst-3, dst+32)]:
            buf = bytearray(range(128))
            buf[48:80] = x.to_bytes(32, "big")
            cases.extend(bytes([dst, flag]) + buf)

with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = Path(tmp) / "probe"
    lib = Path(tmp) / "libnode115_scalar_reduction.rlib"
    rustc = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    subprocess.run([*rustc, "--crate-type=rlib", "--crate-name=node115_scalar_reduction",
                    "src/node115-scalar-reduction/lib.rs", "-o", lib], check=True)
    subprocess.run([*rustc, HERE/"probe.rs", "--extern", f"node115_scalar_reduction={lib}",
                    "-o", exe], check=True)
    result = subprocess.check_output([exe], input=cases)
count = len(cases) // 130
assert len(result) == count * 160
changed = rejected = 0
for k in range(count):
    dst, flag, *raw = cases[130*k:130*k+130]
    actual = result[160*k:160*k+128]
    snapshot = result[160*k+128:160*k+160]
    expected = model(bytearray(raw), dst, flag, events)
    assert actual == expected, (k, dst, flag)
    if flag == 255:
        changed += actual[dst:dst+32] != snapshot
        if dst == 48 and raw[48:80] == list(range(32)):
            print("in-place", actual[48:80].hex(), "snapshot", snapshot.hex())
    rejected += actual != model(bytearray(raw), dst, flag, mutated)
assert changed and rejected
print("full-buffer matches", count, "snapshot differences (null flag)", changed,
      "mutant mismatches", rejected)
