"""RE-001 #3906. Check ignore refresh branches and stores in the linked #115 ELF."""
import hashlib
import json
from pathlib import Path
import subprocess

import capstone as cs

EXPECTED_AFTER_LOG_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '82549b9f4a2bf303cb5cf14703858a66ce777926af1803db4af4767d8e4fa543  src/node115-base/src/crit_msg.rs', 'running 3 tests', 'test crit_msg::tests::suppressed_count_saturates_before_draining ... ok', 'test crit_msg::tests::ignored_short_hit_restores_count_and_rearms_only_short ... ok', 'test crit_msg::tests::only_an_unmatched_production_long_hit_can_poll ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 46 filtered out; finished in 0.00s', '', 'running 1 test', 'test long_gate_skips_short_gate_and_preserves_pending_repeats ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/file_mod_time.rs (work/w8refresh/target/debug/deps/file_mod_time-d5f6d18c2362b06f)', '', 'running 3 tests', 'test only_strictly_newer_representable_whole_seconds_advance ... ok', 'test metadata_boundaries_preserve_errors_and_discard_subseconds ... ok', 'test polling_retries_a_failed_version_and_keeps_a_usable_value ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def after_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_AFTER_LOG_EXACT else 'after.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if after_log_exact_mismatch(open(_exact_dir / 'after.log').read().splitlines()):
    raise AssertionError('after.log exact mismatch')


if not __debug__:
    raise SystemExit("assertions required")
elf = Path("artifacts/node/115/hl-node")
image = elf.read_bytes()
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(image).hexdigest() == sha
print("RE-001 #3906 Linux x86-64 #115", sha, "Capstone", cs.__version__)
index = Path("work/index/node-115-fde")
assert json.loads(index.with_suffix(".json").read_text())["binary_sha256"] == sha
rows = index.with_suffix(".tsv").read_text().splitlines()[1:]
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
code = {}
for lo, hi in [(0x15027d0, 0x15028e1), (0x1509b70, 0x150acf5),
               (0x1549950, 0x1549e18), (0x154a360, 0x154a89d)]:
    row, = [r for r in rows if r.startswith(f"{lo:#x}\t{hi:#x}\t")]
    body = image[lo-4096:hi-4096]
    ins = list(decoder.disasm(body, lo))
    assert sum(i.size for i in ins) == hi - lo
    print(row, len(ins), "instructions")
    code.update((i.address, i) for i in ins)

slots = {0x64e0990: 0x1629690, 0x64e0f70: 0x15ed960, 0x64e0f78: 0x162a9a0,
         0x64e0aa0: 0x16290d0, 0x64e0a10: 0x15027d0, 0x64e0b18: 0x150b310,
         0x64df4a0: 0x635de30, 0x64e0af8: 0x1507f10}
for line in subprocess.check_output(["readelf", "-rW", elf], text=True).splitlines():
    fields = line.split()
    if fields and len(fields[0]) == 16 and int(fields[0], 16) in slots:
        assert fields[2] == "R_X86_64_RELATIVE"
        assert int(fields[3], 16) == slots.pop(int(fields[0], 16))
        print(line.rstrip())
assert not slots
template = b"&Error updating FileModTimeTracker for \xc0\x02: \xc0\0"
assert image[0x432625:0x432625+len(template)] == template
print("432625", repr(template))


def reachable(start, skip=None):
    """Intraprocedural direct branches, calls fall through, no unwind edges."""
    seen = set()
    todo = [start]
    while todo:
        va = todo.pop()
        if va == skip or va in seen:
            continue
        seen.add(va)
        i = code[va]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2"):
            todo.append(va + i.size)
    return seen


# Each required instruction cuts all paths from entry to the destination.
for entry, dest, cuts in [
    (0x1509b70, 0x150a5cc, [0x1509f76, 0x150a39b, 0x150a3f7, 0x150a40e,
                           0x150a41d, 0x150a577, 0x150a59a]),
    (0x1549950, 0x1549b79, [0x154996e, 0x1549ae7, 0x1549aef, 0x1549b05,
                           0x1549b10, 0x1549b31]),
    (0x1549950, 0x1549d84, [0x1549b79, 0x1549b88, 0x1549d2a, 0x1549d36,
                           0x1549d42, 0x1549d49, 0x1549d50, 0x1549d61]),
]:
    assert dest in reachable(entry)
    for cut in cuts:
        assert dest not in reachable(entry, cut), hex(cut)
    print(hex(dest), "requires", *map(hex, cuts))

for start in [0x150a083, 0x150a39d, 0x150a610, 0x150a8de, 0x150abff]:
    assert 0x150a5cc not in reachable(start)
for start in [0x1549b12, 0x1549b4b, 0x1549b8e]:
    path = reachable(start)
    assert path.isdisjoint({0x1549d2a, 0x1549d36, 0x1549d42, 0x1549d49, 0x1549d50})
    assert (0x1549c48 in path) == (start == 0x1549b8e)
print("5 caller exclusions and 3 nonreplacement paths passed")


def rip(va):
    i = code[va]
    m = i.operands[-1].mem
    assert m.base == cs.x86.X86_REG_RIP
    return va + i.size + m.disp


for va, slot in [(0x1509f76, 0x64e0af8), (0x154996e, 0x64e0990),
                 (0x15499a8, 0x64e0f70), (0x1549a03, 0x64e0f78),
                 (0x1549a6f, 0x64e0aa0), (0x1549b05, 0x64e0a10),
                 (0x154a4fe, 0x64e0a10), (0x1549be0, 0x432625),
                 (0x1549c29, 0x64e0b18), (0x1549c86, 0x64df4a0),
                 (0x1549d1c, 0x64df4a0)]:
    assert rip(va) == slot

for va in (0x154a4c3, 0x154a651, 0x154a6d1):
    assert code[va].operands[1].imm == 0x4014000000000000  # 5.0
    assert code[va+10].op_str == "qword ptr [rbx + 0x30], rax"
    assert code[va+14].op_str == "dword ptr [rbx + 0x38], 0"

# Cross-check operands independently of the digest on private instruction edits.
checks = {
    0x150a39b: "je 0x150a3f2", 0x150a3f7: "je 0x150a610",
    0x150a40e: "jne 0x150abff", 0x150a41d: "je 0x150a8de",
    0x150a59a: "lea rdi, [r12 + 0x30]", 0x150a5cc: "call 0x1549950",
    0x1549979: "je 0x1549adf", 0x1549a9d: "setl dl",
    0x1549acc: "setb dl", 0x1549ad7: "jb 0x1549adf",
    0x1549b10: "jne 0x1549b20", 0x1549b34: "setg al",
    0x1549b3d: "seta al", 0x1549b49: "ja 0x1549b63",
    0x1549b79: "call 0x15039e0", 0x1549b88: "jno 0x1549c53",
    0x1549c48: "mov qword ptr [r15 + 0x48], rbx",
    0x1549d2a: "mov qword ptr [rbx + 0x10], rax",
    0x1549d36: "movups xmmword ptr [rbx], xmm0",
    0x1549d61: "mov qword ptr [rbx + 0x48], 0",
}


def check(i):
    assert f"{i.mnemonic} {i.op_str}" == checks[i.address], hex(i.address)


for va in checks:
    check(code[va])
for va, offset in [(0x150a41d, 1), (0x1549ad7, 0), (0x1549b49, 0),
                   (0x1549b88, 1), (0x1549c48, -1), (0x1549d2a, -1)]:
    edit = bytearray(code[va].bytes)
    edit[offset] ^= 4 if va in (0x1549ad7, 0x1549b49) else 1
    changed, = decoder.disasm(bytes(edit), va)
    try:
        check(changed)
    except AssertionError:
        print("rejected", hex(va), edit.hex(), changed.mnemonic, changed.op_str)
    else:
        raise AssertionError(hex(va))

for va, i in code.items():
    if va in checks or any(a <= va <= b for a, b in [
        (0x1502848, 0x150288a), (0x1509f5e, 0x1509f7c), (0x150a399, 0x150a39b),
        (0x150a3d7, 0x150a41d), (0x150a59a, 0x150a5d9), (0x150a8ca, 0x150a8dc),
        (0x1549961, 0x15499a8), (0x1549a9a, 0x1549b4d), (0x1549b5f, 0x1549b96),
        (0x1549c29, 0x1549d86), (0x154a6d1, 0x154a6e6)
    ]):
        print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
