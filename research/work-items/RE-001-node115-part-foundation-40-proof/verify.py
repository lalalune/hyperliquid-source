"""Static #115 char-arm comparison. Run from repository root with Python 3."""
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
print("RE-001 #3906 node #115", sha(raw), "capstone", cs.__version__, flush=True)
print("character.rs", sha(src.read_bytes()), flush=True)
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
print("RELA", edges, flush=True)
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
    print("FDE", hex(fde), header.hex(), hex(start), length, count, digest, flush=True)
    return {i.address: i for i in rows}


def rip(i):
    return i.address + i.size + i.operands[1].mem.disp


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip(), flush=True)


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
print("shared literal", spaces.hex(), flush=True)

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
print(subprocess.check_output(rust + ["-V"], text=True).strip(), flush=True)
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
print("inputs", sha(inputs.encode()), "output", sha(output.encode()), flush=True)
print("traces", len(rows), "mismatches 0", flush=True)
for row in [(10, 0, 128, 256, 0, 256), (266, 1, 0, 7, 255, 256), (10, 255, 128, 7, 0, 256)]:
    print(row, actual[rows.index(row)], flush=True)

# Alter the real CMP immediate in a private copy, re-decode without the
# digest guard, and count observable disagreements against the same Rust run.
pc = 0x1686bb7
bad = bytearray(read(char, 95))
bad[pc - char + a[pc].imm_offset] ^= 1
mutant = {i.address: i for i in md.disasm(bad, char)}[pc]
show(mutant)
changed = [row for row, got in zip(rows, actual) if trace(row, mutant) != got]
assert changed and {r[0] for r in changed} == {10, 11}
print("corrupt LF rejected", len(changed), "first", changed[0], flush=True)

missed = [row for row, want, got in zip(rows, expected, wrong, strict=True) if want != got]
assert {r[0] for r in missed} == {0x10a, 0x1000a, 0x10ff0a}
print("compiled u8 narrowing rejected", len(missed), "first", missed[0], flush=True)
