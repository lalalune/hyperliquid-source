"""Run from repository root. Only independently built Rust runs."""
import hashlib
import math
from pathlib import Path
import platform
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PARAM = 0x5ba9f00
TRIM = 0x5baa6f0
INIT = 0x5ba8150
DEC = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DEC.detail = True


def check(ok, where):
    if not ok:
        raise ValueError(where)


def decode(start, data):
    body = {i.address: i for i in DEC.disasm(data, start)}
    check(sum(i.size for i in body.values()) == len(data), hex(start))
    for i in body.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            check(i.operands[0].imm in body, hex(i.address))
    return body


def numeric(data):
    body = decode(PARAM, data)
    for addr, expected in {
        0x5ba9f3d: "call 0x5baa6f0", 0x5ba9f45: "je 0x5ba9f5f",
        0x5ba9f53: "cmp esi, 0x2b", 0x5ba9f58: "cmp esi, 0x2d",
        0x5ba9f8c: "cmp sil, 0x2b", 0x5ba9f90: "sete cl",
        0x5ba9fa2: "cmp rdi, 0x11", 0x5ba9fa6: "jae 0x5ba9ff6",
        0x5ba9fd4: "add edx, -0x30", 0x5ba9fd7: "cmp edx, 9",
        0x5ba9fda: "ja 0x5baa04c", 0x5ba9fef: "jne 0x5ba9fd0",
        0x5ba9fff: "mov edi, 0xa", 0x5baa015: "mul rdi",
        0x5baa018: "jo 0x5ba9f62", 0x5baa026: "add edx, -0x30",
        0x5baa029: "add r12, rdx", 0x5baa02c: "setb al",
        0x5baa02f: "cmp edx, 9", 0x5baa032: "ja 0x5ba9f62",
        0x5baa03b: "test al, al", 0x5baa03d: "je 0x5baa00a",
        0x5baa054: "mov r15d, 1", 0x5ba9f75: "mov rax, r15",
        0x5ba9f78: "mov rdx, r12",
    }.items():
        i = body[addr]
        check(i.mnemonic + " " + i.op_str == expected, hex(addr))
    return body


def rip(i):
    mem = i.operands[1].mem
    check(mem.base == cs.x86.X86_REG_RIP, hex(i.address))
    return i.address + i.size + mem.disp


EXPECTED_BEFORE_LOG_EXACT = ['', 'running 5 tests', 'test tests::saturating_unsigned_conversion ... ok', 'test tests::nonzero_cached_word_takes_precedence ... ok', 'test tests::skip_and_zero_publication_are_different_effects ... ok', 'test tests::empty_success_mask_does_not_use_sysconf_fallback ... ok', 'test tests::separately_rounded_inputs_disagree_with_integer_ceildiv ... ok', '', 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def before_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BEFORE_LOG_EXACT else 'before.log'

EXPECTED_TESTS_LOG_EXACT = ['   Compiling node115-cpu-quota v0.1.0 (/var/tmp/hl115/part-foundation-33/tree/src/node115-cpu-quota)', '    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.20s', '     Running unittests src/lib.rs (work/cpu33/debug/deps/node115_cpu_quota-7cdbba5cd8ce9924)', '', 'running 7 tests', 'test tests::empty_success_mask_does_not_use_sysconf_fallback ... ok', 'test tests::saturating_unsigned_conversion ... ok', 'test tests::skip_and_zero_publication_are_different_effects ... ok', 'test tests::separately_rounded_inputs_disagree_with_integer_ceildiv ... ok', 'test tests::nonzero_cached_word_takes_precedence ... ok', 'test tests::v1_admission_precedes_rounding ... ok', 'test tests::v1_parameter_boundaries ... ok', '', 'test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_cpu_quota', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def tests_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_TESTS_LOG_EXACT else 'tests.log'


def static(f):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if before_log_exact_mismatch(open(_exact_dir / 'before.log').read().splitlines()):
        raise AssertionError('before.log exact mismatch')
    if tests_log_exact_mismatch(open(_exact_dir / 'tests.log').read().splitlines()):
        raise AssertionError('tests.log exact mismatch')
    check(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "node digest")
    print("RE-001 #3906 node #115", SHA, platform.machine(), "Capstone", cs.__version__)
    elf = ELFFile(f)

    def read(va, size):
        off, = elf.address_offsets(va, size)
        f.seek(off)
        return f.read(size)

    bodies = {}
    for start, end, fde, cie in [
        (INIT, 0x5ba9a92, 0x13c5760, 0x103d604),
        (PARAM, 0x5baa07d, 0x13c5808, 0x103d604),
        (TRIM, 0x5baa987, 0xfd65b4, 0xca6ed8),
    ]:
        back, delta, length = struct.unpack("<IiI", read(fde + 4, 12))
        check((fde + 4 - back, fde + 8 + delta, length) ==
              (cie, start, end - start), "FDE")
        data = read(start, length)
        bodies[start] = numeric(data) if start == PARAM else decode(start, data)
        print(f"FDE {fde:x} [{start:x},{end:x}) instructions={len(bodies[start])}")
    caller = bodies[INIT]
    for lea, call, label in [(0x5ba9185, 0x5ba9197, b"cpu.cfs_quota_us"),
                             (0x5ba91ac, 0x5ba91be, b"cpu.cfs_period_us")]:
        check(read(rip(caller[lea]), caller[lea + 7].operands[1].imm) == label, label)
        check(caller[call].mnemonic == "call" and caller[call].op_str == hex(PARAM), call)
        print(label.decode(), hex(rip(caller[lea])), "call", hex(call), "->", hex(PARAM))
    trim = bodies[TRIM]
    slot = rip(trim[0x5baa701])
    check(slot == rip(trim[0x5baa859]) == 0x64dfc30, "trim references")
    rows = struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
    check([(kind, addr) for va, kind, addr in rows if va == slot] == [(8, 0x479266)], "RELA")
    table = read(0x479266, 256)
    def both(front, back):
        a, b = trim[front], trim[back]
        check(a.mnemonic == b.mnemonic == "cmp" and
              a.operands[1].imm == b.operands[1].imm, hex(front))
        return a.operands[1].imm

    starts = [-trim[a].operands[1].mem.disp for a in (0x5baa7c9, 0x5baa89a, 0x5baa901)]
    check(starts == [9, 9, 9], "ASCII trim")
    check(trim[0x5baa718].op_str == "r9b, 1" and
          trim[0x5baa86b].op_str == "r10b, 1", "table bit")
    spaces = {*range(starts[0], starts[0] + both(0x5baa7cd, 0x5baa905)),
              both(0x5baa7d7, 0x5baa90f), both(0x5baa802, 0x5baa93a),
              both(0x5baa822, 0x5baa95a)}
    page = both(0x5baa812, 0x5baa94a) << 8
    spaces.update(i for i in range(128, 256) if table[i] & 1)
    spaces.update(page + i for i in range(256) if table[i] & 2)
    print("RELATIVE 64dfc30 -> 479266 whitespace", " ".join(f"{i:04x}" for i in sorted(spaces)))
    for body, lo, hi in [(caller, 0x5ba919c, 0x5ba91d2),
                         (bodies[PARAM], 0x5ba9f3d, 0x5baa05f),
                         (trim, 0x5baa7c9, 0x5baa83c), (trim, 0x5baa901, 0x5baa984)]:
        for a, i in body.items():
            if lo <= a < hi and i.mnemonic in ("cmp", "test", "call", "mul", "jo", "ja",
                                                "jae", "jb", "je", "jne", "setb", "shr"):
                print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    bad = bytearray(read(PARAM, 381))
    bad[0x5ba9fda - PARAM] ^= 1  # ja -> jbe, still a valid branch to a boundary
    try:
        numeric(bad)
    except ValueError as e:
        check(str(e) == "0x5ba9fda", e)
        print("rejected inverted short digit branch at", e)
    else:
        raise ValueError("corruption accepted")
    return spaces


def compare(spaces, tmp):
    compiler = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    lib = tmp / "libnode115_cpu_quota.rlib"
    subprocess.run(compiler + ["--crate-type=rlib", "--crate-name=node115_cpu_quota",
                               "src/node115-cpu-quota/src/lib.rs", "-o", lib], check=True)
    exe = tmp / "probe"
    subprocess.run(compiler + [HERE / "probe.rs", "--extern", f"node115_cpu_quota={lib}",
                               "-o", exe], check=True)
    maximum = (1 << 64) - 1
    whitespace = "".join(map(chr, sorted(spaces)))

    def parse(s):
        digits = s.strip(whitespace).removeprefix("+")
        if not digits or any(c < "0" or c > "9" for c in digits):
            return None
        value = int(digits)
        return value if value <= maximum else None

    def show(n):
        return "None" if n is None else f"Some({n})"

    samples = ["", " ", "-", "+", "-0", "-1", "++1", "+ 1", "１２", "1_2",
               "1\0", "0x10", "max", "0", " +00 ", "1", " +19\t", "1\u200b",
               "0" * 255 + "1", str((1 << 53) + 1)]
    samples += [str(maximum + n) for n in range(-10, 12)]
    for n in (1, 16, 17, 20, 21):
        for sign in ("", "+"):
            for c in "/0123456789:":
                for pos in range(n):
                    samples.append(sign + "0" * pos + c + "0" * (n - pos - 1))
    pairs = sorted({pair for s in samples for pair in [(s, "3"), ("17", s)]})
    raw = "".join(f"{q}|{p}\n" for q, p in pairs)
    lines = subprocess.check_output([exe], input=raw, text=True).splitlines()
    check(lines[:len(spaces)] == [f"space {i:x}" for i in sorted(spaces)], "whitespace")
    results = lines[len(spaces):]
    check(len(results) == len(pairs), "record count")
    accepted = 0
    for (q, p), result in zip(pairs, results):
        x, y = parse(q), parse(p)
        rounded = None
        if x is not None and y:
            rounded = min(maximum, math.ceil(float(x) / float(y)))
            accepted += 1
        expected = " ".join(map(show, (x, y, rounded)))
        check(result == expected, (q, p, result, expected))
        if p == "3" and q in ("-1", str(maximum), str(maximum + 1), str(maximum + 5)):
            print(repr(q), "/", p, result)
    print(f"1112064 Unicode scalars both ends, {len(spaces)} spaces")
    print(f"{len(pairs)} distinct pairs, {accepted} admitted, {len(pairs)-accepted} rejected, 0 mismatches")


if __name__ == "__main__":
    with open("artifacts/node/115/hl-node", "rb") as target:
        spaces = static(target)
    with tempfile.TemporaryDirectory(dir="work") as out:
        compare(spaces, Path(out))
