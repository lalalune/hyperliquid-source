"""Compare the actual initializer edge and exercise removal with synthetic argv."""
import importlib.util
from pathlib import Path
import subprocess
import json
import struct
import re

here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("once", here.parent/"resume-once/check.py")
once = importlib.util.module_from_spec(spec)
spec.loader.exec_module(once)
root, src = once.root, once.src
root.mkdir()
mode = Path("src/node115-base/src/build_mode.rs")
(root/"build_mode.rs").write_bytes(mode.read_bytes())
print(mode, once.sha(mode.read_bytes()))
fragment = (src/"resume.rs").read_text(encoding="utf-8").replace(
    "static LAZY_308: LazyLock<String> = LazyLock::new(String::new);",
    (src/"resume_arguments.rs").read_text(encoding="utf-8"))
obj = once.build(fragment)
cell, sections, links = once.trace(obj)
print(cell)
init = cell[0][2]
print(len(sections[init]), links.get(init))
assert len(cell) == 1 and cell[0][:2] == ["0000000000000000", "R_X86_64_64"]
assert "env4args" in links[init][0][2]
raw, ins = once.body(0x1568de0)
assert len(raw) == 2364 and len(sections[init]) == 2202
for name, buf in [("source", sections[init]), ("target", raw)]:
    print(name, once.sha(buf), buf.hex())
msg = b"assertion failed: !arg.ends_with('/')"
assert once.data[0x4676f8:0x4676f8+37] == msg
assert any(msg in b for b in sections.values())
print(msg)
for i in ins:
    if i.address in (0x1568f40, 0x15692ca, 0x15692d0) or 0x1569663 <= i.address <= 0x1569676:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
by = {i.address: i for i in ins}
assert by[0x15692d0].op_str == "0x1569663"
assert 0x156966a+by[0x1569663].disp == 0x4676f8
trim = once.section("12trim_matches")
assert len([r for r in links[init] if r[2].split("-")[0] == ".text."+trim[0]]) == 2
assert [i.address for i in ins if i.mnemonic == "call" and i.op_str == "0x150caf0"] == [
    0x1568e9c, 0x15695bb]
assert all("WHITESPACE_MAP" in r[2] for r in trim[2])
once.compare(0x150caf0, trim, [0x64dfc30]*2)
for a in (0x2bee530, 0x54c9810, 0x54c9950):
    target, code = once.body(a)
    layout = json.loads((once.base/"records.json").read_bytes())["records"]
    row, = [r for r in layout if r["start"] == a]
    name = ".text."+row["compiled_symbol"]
    buf = sections[name]
    print(name, once.sha(buf), buf.hex())
    assert once.sha(buf) == row["source_body_sha256"]
    placed = bytearray(buf)
    destinations = [0x44e0810, 0x243fb20 if a == 0x2bee530 else 0x51d6a30,
                    0x64f01c0, 0x64f01c0, 0x64f01c0, 0x63fe250, 0x63fe278,
                    0x64df9f0, 0x7d3212, 0x648c5f8, 0x648b9a8, 0x64df6a0,
                    0x44e0810, 0x63f0a50, 0x64df4c0]
    for (off, kind, symbol), dest in zip(links[name], destinations, strict=True):
        pos = int(off, 16)
        assert kind in ("R_X86_64_PC32", "R_X86_64_PLT32", "R_X86_64_GOTPCREL")
        add = int(re.search(r"([+-]0x[0-9a-f]+)$", symbol)[1], 16)
        print(hex(pos), kind, symbol, hex(dest))
        struct.pack_into("<i", placed, pos, dest+add-a-pos)
    assert placed == target
    print("placed", len(placed), placed.hex())
    selected = [i for i in code if 129 <= i.address-a < 152]
    for i in selected:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert [i.mnemonic for i in selected] == ["call", "mov", "test", "je", "mov", "test", "jne"]
    assert selected[3].op_str == hex(a+152) and selected[-1].op_str == hex(a+174)
_, code = once.body(0x5c87d50)
for i in code:
    if i.address in (0x5c87f3f, 0x5c87f44, 0x5c87f67):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
assert [i.mnemonic for i in code if i.address in (0x5c87f3f, 0x5c87f44, 0x5c87f67)] == [
    "mov", "xchg", "call"]

# Expose only the existing synthetic row constructor in a fresh process.
text = (root/"hip3_check.rs").read_text(encoding="utf-8").replace("#[cfg(test)]", "").replace(
    "fn row(", "pub(super) fn row(")
text = text[:text.index("fn main()")]+(here/"cases.rs").read_text(encoding="utf-8")
for old in [True, False]:
    case = root/"exercise.rs"
    case.write_text(text.replace("|| build_mode::argument_summary(std::env::args())",
                                 "String::new") if old else text, encoding="utf-8")
    print("exercise", once.sha(case.read_bytes()))
    binary = root/"owned"
    once.run(*once.flags, "--extern", f"ext={root}/libext.rlib", case, "-o", binary)
    for args, expected in [
        (["/opt/cham/run-client", "--discard", "  Mixed\u3000", "", "Case"], 'summary "run Mixed  Case"'),
        (["client", "--/cham/", "run-client", "-x"], 'summary "client run-client -x"'),
        (["client", "--bad", "/opt/cham/"], None),
        (["client", "--bad", b"\xff"], None),
    ]:
        result = subprocess.run(args, executable=binary, capture_output=True, text=True)
        print("old" if old else "new", args, result.returncode, repr(result.stdout.strip()))
        if old:
            assert (result.returncode == 101 if expected is None else
                    result.returncode == 0 and result.stdout.strip() == 'summary ""')
        else:
            assert result.returncode == 0
            assert result.stdout.strip() == (expected or
                "first panic, repeat miss OK, other layout poisoned, both keys absent")
