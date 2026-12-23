# SPDX-License-Identifier: MIT
"""Rebuild the previous #3921 extraAgents model with branch layout hints."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("Run without -O")
start, end = 0x2B7C650, 0x2B7C756
node = Path("artifacts/node/115/hl-node")
old = Path("research/work-items/RE-012-node115-m-info-api-a")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
md = Cs(CS_ARCH_X86, CS_MODE_64)
print("RE-012-i3921-pair23-A-reader", digest)
with node.open("rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == digest
    sec = ELFFile(f).get_section_by_name(".text")
    f.seek(sec["sh_offset"] + start - sec["sh_addr"])
    target = f.read(end - start)
    assert sha(target) == "b011b408b32f60ce6925e2502895704c6cb9b6e50ff345169ab0f2db49121c23"
with open("work/index/node-115-fde.tsv") as f:
    row, = [line.strip() for line in f if line.startswith("0x2b7c650\t")]
    assert row.split()[:5] == ["0x2b7c650", "0x2b7c756", "262", ".text", "0x1186110"]
    print("FDE", row)

# No replacement of instructions or object bytes. The hints have no semantic
# effect. They describe a compiler experiment, not observed event frequencies.
original = (old / "reader.rs").read_bytes()
assert sha(original) == "ebb4370e51c7fc8d3f2dd5ee3c05bb46fc91fa0f75f54c80b0242604ee9c713a"
src = original.decode()
for anchor in ["        return Rows::empty();", "    let mut rows = if bytes == 0 {"]:
    assert src.count(anchor) == 1
    src = src.replace(anchor, anchor[:len(anchor) - len(anchor.lstrip())] + "std::hint::cold_path();\n" + anchor)


def build(directory, text):
    path = directory / "reader.rs"
    path.write_text(text)
    obj = directory / "reader.o"
    subprocess.run(["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "-O",
                    "--edition=2015", "--crate-type=lib", "--emit=obj", str(path),
                    "-o", str(obj)], check=True)
    with obj.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab")
        sym, = syms.get_symbol_by_name("reader")
        assert sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
        data = elf.get_section(sym["st_shndx"]).data()
        assert sym["st_size"] == len(data)
        rels = []
        for r in elf.get_section_by_name(".rela.text.reader").iter_relocations():
            s = syms.get_symbol(r["r_info_sym"])
            name = s.name or elf.get_section(s["st_shndx"]).name
            rels.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
        return data, sorted(rels)


with tempfile.TemporaryDirectory(dir="work") as temp:
    tmp = Path(temp)
    baseline, _ = build(tmp, original.decode())
    assert baseline == (old / "reader.bin").read_bytes() and len(baseline) == 263
    print("baseline", len(baseline), sha(baseline))
    for n in ("a", "b"):
        d = tmp / n
        d.mkdir()
        candidate = build(d, src)
        if n == "a":
            body, rels = candidate
        assert candidate == (body, rels)
        print(n, "source", sha(src.encode()), "object symbol", len(body), sha(body))
    subprocess.run(["rustc", "+1.95.0", "-O", "--edition=2015", "--test", str(d / "reader.rs"),
                    "-o", str(tmp / "tests")], check=True)
    results = subprocess.check_output([str(tmp / "tests"), "--test-threads=1"], text=True)
    tests = [line for line in results.splitlines() if line.startswith("test seams::")]
    assert len(tests) == 5 and all(t.endswith(" ... ok") for t in tests)
    print(*tests, sep="\n")

# These helper roles and GOT slots were independently mapped by the earlier
# reader packet. Check the rel32 endpoints, not just the relocation offsets.
expected = [(0x19, "3get", 0x4716A30), (0x40, "fail", 0x64DF498),
            (0x71, "malloc", 0x64DF480), (0x87, "fail", 0x64DF498),
            (0xCD, "4fold", 0x294A930), (0xFA, "7cleanup", 0x23124E0),
            (0x102, "_Unwind_Resume", 0x63F0A50)]


def compare(captured, code, show=False):
    assert len(captured) == len(code) == 262
    occupied = set()
    for (off, kind, addend, sym), (pos, role, dest) in zip(rels, expected, strict=True):
        got = role in ("malloc", "fail")
        assert kind == (9 if got else 4) and addend == -4 and role in sym and pos == off
        assert code[off:off+4] == bytes(4)
        assert code[:off].endswith(b"\xff\x15" if got else b"\xe8")
        actual = start + off + 4 + int.from_bytes(captured[off:off+4], "little", signed=True)
        assert actual == dest
        occupied.update(range(off, off+4))
        if show:
            print(hex(off), kind, addend, sym, "slot" if got else "direct", hex(actual))
    raw = [i for i in range(262) if code[i] != captured[i]]
    residual = sorted(set(raw) - occupied)
    assert residual == [0x24, 0x28, 0x6B, 0x77, 0x84, 0x94]
    if show:
        print("raw equal", 262-len(raw), "of 262, residual after relocation fields", list(map(hex, residual)))
    # Secondary diagnostic only. Compare the two live registers throughout
    # the interval after the prologue and before the restoring pop instructions.
    def rename(m):
        return "r15" if m[0] == "r12" else "r12"
    total = 0
    for lhs, rhs in zip(md.disasm(captured, 0), md.disasm(code, 0), strict=True):
        assert (lhs.address, lhs.size, lhs.mnemonic) == (rhs.address, rhs.size, rhs.mnemonic)
        total += lhs.size
        if lhs.mnemonic == "call":
            assert lhs.address + lhs.size - 4 in occupied
            continue
        args = rhs.op_str
        if 0x22 <= rhs.address < 0xE2:
            args = re.sub(r"\br1[25]\b", rename, args)
        assert lhs.op_str == args
        if show and lhs.op_str != rhs.op_str:
            print(hex(lhs.address), lhs.mnemonic, lhs.op_str, "<-", rhs.op_str)
    assert total == 262


for name, raw in [("target", target), ("object", body)]:
    print(name, sha(raw), raw.hex())
compare(target, body, True)
for off in (0x19, 0x40, 0x24, 0x3A, 0x84, 0x95):
    trial = bytearray(target)
    trial[off] ^= 1
    try:
        compare(bytes(trial), body)
    except AssertionError:
        print("rejected target flip", hex(off))
    else:
        raise AssertionError(off)
