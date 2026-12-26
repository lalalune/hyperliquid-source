"""Static #115 char-arm comparison. Run from repository root with Python 3."""

EXPECTED_CARGO_EXACT = ['   Compiling node115-newline-requests v0.1.0 (/var/tmp/hl115/part-foundation-40/tree/src/node115-newline-requests)', '    Finished `release` profile [optimized] target(s) in 0.88s', '     Running unittests src/lib.rs (work/f40/target/release/deps/node115_newline_requests-c0b684edd20b2396)', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/character.rs (work/f40/target/release/deps/character-0527e8ee76bc4a92)', '', 'running 2 tests', 'test bulk_and_character_requests_share_pending_indent ... ok', 'test failure_before_and_after_flag_store ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/target_emulation.rs (work/f40/target/release/deps/target_emulation-96a27992af6b3e1f)', '', 'running 1 test', 'test requests_status_and_flag_match_target_rows ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/target_vectors.rs (work/f40/target/release/deps/target_vectors-69e68a254c2784f2)', '', 'running 2 tests', 'test normalizes_nonzero_callback_error_to_one_and_stops_immediately ... ok', 'test emits_four_space_indent_only_when_flag_nonzero_and_updates_flag_per_line ... ok', '', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '   Doc-tests node115_newline_requests', '', 'running 0 tests', '', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s']

def cargo_exact_mismatch(value):
    return None if list(value) == EXPECTED_CARGO_EXACT else 'cargo.log'

EXPECTED_OFFLINE_EXACT = ['RE-001 #3906 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'character.rs a2471b2491fc8bebb8bdf6572ab1bfba5940144821ac58af9b0b86dc45add08c', "RELA [('0x6407910', 8, '0x1686bd0'), ('0x6407918', 8, '0x1686b70'), ('0x64e00a0', 8, '0x1686bd0')]", 'FDE 0xcc36a4 28000000d0c7010024359c0076020000 0x1686bd0 630 173 fc968173616031f08d0a0e77dedca4e6cc4b81ddd1f7cb57e74b10cfae20cb2d', '1686bf5 488b4710 mov rax, qword ptr [rdi + 0x10]', '1686bfd 488b07 mov rax, qword ptr [rdi]', '1686c04 488b4708 mov rax, qword ptr [rdi + 8]', '1686c52 ff5018 call qword ptr [rax + 0x18]', '1686e0b 488d351633ddfe lea rsi, [rip - 0x122ccea]', '1686e16 ff5018 call qword ptr [rax + 0x18]', 'FDE 0xcc3674 2c000000a0c70100f4349c005f000000 0x1686b70 95 37 f6b8b87fe6061bbd9d6ac77b92485bb94fa838e6f8c3c36f31d339dd7da98b86', '1686b70 55 push rbp', '1686b71 4889e5 mov rbp, rsp', '1686b74 4157 push r15', '1686b76 4156 push r14', '1686b78 4154 push r12', '1686b7a 53 push rbx', '1686b7b 4c8b7710 mov r14, qword ptr [rdi + 0x10]', '1686b7f 488b1f mov rbx, qword ptr [rdi]', '1686b82 4c8b7f08 mov r15, qword ptr [rdi + 8]', '1686b86 41803e00 cmp byte ptr [r14], 0', '1686b8a 742b je 0x1686bb7', '1686b8c 488d059535ddfe lea rax, [rip - 0x122ca6b]', '1686b93 ba04000000 mov edx, 4', '1686b98 4889df mov rdi, rbx', '1686b9b 4189f4 mov r12d, esi', '1686b9e 4889c6 mov rsi, rax', '1686ba1 41ff5718 call qword ptr [r15 + 0x18]', '1686ba5 4489e6 mov esi, r12d', '1686ba8 84c0 test al, al', '1686baa 740b je 0x1686bb7', '1686bac b001 mov al, 1', '1686bae 5b pop rbx', '1686baf 415c pop r12', '1686bb1 415e pop r14', '1686bb3 415f pop r15', '1686bb5 5d pop rbp', '1686bb6 c3 ret', '1686bb7 83fe0a cmp esi, 0xa', '1686bba 410f9406 sete byte ptr [r14]', '1686bbe 498b4720 mov rax, qword ptr [r15 + 0x20]', '1686bc2 4889df mov rdi, rbx', '1686bc5 5b pop rbx', '1686bc6 415c pop r12', '1686bc8 415e pop r14', '1686bca 415f pop r15', '1686bcc 5d pop rbp', '1686bcd ffe0 jmp rax', 'shared literal 20202020', 'rustc 1.95.0 (59807616e 2026-04-14)', 'inputs b76edfadae13d51fc83d84b07fc95574c3c3423b68f1509507746b89717b70c5 output e9777d9d032cb79095eb8d50b67a9d5fb7187188d952723ee0b438fb4720d0ee', 'traces 2499 mismatches 0', '(10, 0, 128, 256, 0, 256) 128 1 c10@1', '(266, 1, 0, 7, 255, 256) 255 0 i538976288@1 c266@0', '(10, 255, 128, 7, 0, 256) 1 7 i538976288@255', '1686bb7 83fe0b cmp esi, 0xb', 'corrupt LF rejected 240 first (10, 0, 0, 256, 0, 256)', 'compiled u8 narrowing rejected 360 first (266, 0, 0, 256, 0, 256)']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if cargo_exact_mismatch((_packet / 'cargo.log').read_text().splitlines()):
        raise SystemExit('cargo.log exact mismatch')
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')

_exact_packet_check()
import hashlib
import itertools
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

packet = Path(__file__).resolve().parent
src = Path("src/node115-newline-requests/src/character.rs")
target = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
raw = target.read_bytes()
assert sha(raw) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3906 node #115", sha(raw), "capstone", cs.__version__)
print("character.rs", sha(src.read_bytes()))
with target.open("rb") as f:
    elf = ELFFile(f)
    sections = [elf.get_section_by_name(n) for n in (".text", ".rodata", ".eh_frame")]
    rela = elf.get_section_by_name(".rela.dyn").data()


def read(va, size):
    s, = [s for s in sections if s["sh_addr"] <= va and
          va + size <= s["sh_addr"] + s["sh_size"]]
    off = va - s["sh_addr"] + s["sh_offset"]
    return raw[off:off + size]


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
char, bulk = 0x1686b70, 0x1686bd0
table = 0x64078f8
edges = [(hex(a), t, hex(v)) for a, t, v in struct.iter_unpack("<QQq", rela)
         if table + 24 <= a < table + 40 or v in (char, bulk)]
assert sorted(edges) == [('0x6407910', 8, hex(bulk)), ('0x6407918', 8, hex(char)),
                         ('0x64e00a0', 8, hex(bulk))]
print("RELA", edges)
cie = 0xca6ed8
assert read(cie, 17).hex() == "1400000000000000017a5200017810011b"  # zR pcrel sdata4


def body(fde, start, length, count, digest):
    header = read(fde, 16)
    size, back, delta, extent = struct.unpack("<IIiI", header)
    assert fde + 4 - back == cie and size >= 12
    assert (fde + 8 + delta, extent) == (start, length)
    code = read(start, length)
    assert sha(code) == digest
    rows = list(md.disasm(code, start))
    assert len(rows) == count and rows[-1].address + rows[-1].size == start + length
    print("FDE", hex(fde), header.hex(), hex(start), length, count, digest)
    return {i.address: i for i in rows}


def rip(i):
    return i.address + i.size + i.operands[1].mem.disp


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


b = body(0xcc36a4, bulk, 630, 173, "fc968173616031f08d0a0e77dedca4e6cc4b81ddd1f7cb57e74b10cfae20cb2d")
for pc in [0x1686bf5, 0x1686bfd, 0x1686c04, 0x1686c52, 0x1686e0b, 0x1686e16]:
    show(b[pc])
a = body(0xcc3674, char, 95, 37, "f6b8b87fe6061bbd9d6ac77b92485bb94fa838e6f8c3c36f31d339dd7da98b86")
for i in a.values():
    show(i)
assert [i.mnemonic for i in a.values() if i.group(cs.CS_GRP_JUMP)] == ["je", "je", "jmp"]
assert all(a[pc].operands[0].imm == 0x1686bb7 for pc in (0x1686b8a, 0x1686baa))
assert a[0x1686ba1].operands[0].mem.disp == 24
assert a[0x1686bbe].operands[1].mem.disp == 32
assert rip(a[0x1686b8c]) == rip(b[0x1686e0b]) == 0x45a128
spaces = read(0x45a128, a[0x1686b93].operands[1].imm)
assert spaces == b"    "
print("shared literal", spaces.hex())

# Project the three normal paths from the pinned disassembly. Script pairs
# are consumed in call order. 256 means preserve the flag.
def trace(row, cmp):
    scalar, flag, *script = row
    events = ""
    if flag != a[0x1686b86].operands[1].imm:
        events += f" i{int.from_bytes(spaces, 'little')}@{flag}"
        status, edit, *script = script
        if edit < 256:
            flag = edit
        if status:
            return f"{a[0x1686bac].operands[1].imm} {flag}{events}"
    mask = (1 << (8 * cmp.operands[0].size)) - 1
    flag = int((scalar & mask) == cmp.operands[1].imm)
    events += f" c{scalar}@{flag}"
    status, edit = script[:2]
    return f"{status} {edit if edit < 256 else flag}{events}"


scalars = [0, 9, 10, 11, 13, 127, 128, 0x10a, 0x7ff, 0x800, 0xd7ff, 0xe000,
           0xffff, 0x10000, 0x1000a, 0x10ff0a, 0x10ffff]
actions = list(itertools.product([0, 1, 128, 255], [256, 0, 7]))
rows = [(c, f, *first, *second) for c, f, first in
        itertools.product(scalars, [0, 1, 128, 255], actions)
        for second in (actions if f and not first[0] else [(0, 256)])]
inputs = "".join(" ".join(map(str, row)) + "\n" for row in rows)
expected = [trace(row, a[0x1686bb7]) for row in rows]
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libnode115_character.rlib"
    exe = Path(tmp) / "probe"
    flags = rust + ["--edition=2024", "-O", "-Cpanic=abort"]
    def run(source):
        subprocess.run(flags + ["--crate-name=node115_character", "--crate-type=rlib",
                                source, "-o", lib], check=True)
        subprocess.run(flags + [packet / "probe.rs", "--extern", f"node115_character={lib}",
                                "-o", exe], check=True)
        return subprocess.check_output([exe], input=inputs, text=True)

    output = run(src)
    narrow = Path(tmp) / "narrow.rs"
    narrow.write_text(src.read_text().replace(r"value == '\n'", "value as u8 == 10"))
    wrong = run(narrow).splitlines()
actual = output.splitlines()
for row, want, got in zip(rows, expected, actual, strict=True):
    assert want == got, (row, want, got)
print("inputs", sha(inputs.encode()), "output", sha(output.encode()))
print("traces", len(rows), "mismatches 0")
for row in [(10, 0, 128, 256, 0, 256), (266, 1, 0, 7, 255, 256), (10, 255, 128, 7, 0, 256)]:
    print(row, actual[rows.index(row)])

# Alter the real CMP immediate in a private copy, re-decode without the
# digest guard, and count observable disagreements against the same Rust run.
pc = 0x1686bb7
bad = bytearray(read(char, 95))
bad[pc - char + a[pc].imm_offset] ^= 1
mutant = {i.address: i for i in md.disasm(bad, char)}[pc]
show(mutant)
changed = [row for row, got in zip(rows, actual) if trace(row, mutant) != got]
assert changed and {r[0] for r in changed} == {10, 11}
print("corrupt LF rejected", len(changed), "first", changed[0])

missed = [row for row, want, got in zip(rows, expected, wrong, strict=True) if want != got]
assert {r[0] for r in missed} == {0x10a, 0x1000a, 0x10ff0a}
print("compiled u8 narrowing rejected", len(missed), "first", missed[0])
