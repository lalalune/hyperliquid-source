"""Static linked VA projection for failed run-name lookups."""
from pathlib import Path
import json
import runpy
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent
shared = runpy.run_path(str(here.parents[1] / "RE-012-node115-cli-command-factory/validator-reason/check.py"))
img, span, rel, fde = (shared[k] for k in ("img", "span", "rel", "fde"))
for pc in (0x564e1a0, 0x5656bf0, 0x163a4b0, 0x1630c90, 0x166abb0, 0x1635940, 0x1673b90):
    fde(pc)


def indirect(pc, target):
    slot = rel(pc, b"\xff\x15")
    print(hex(slot), "->", hex(img.relative[slot]))
    assert img.relative[slot] == target


for pc in (0x564e23a, 0x564e320):
    indirect(pc, 0x163a4b0)
for pc in (0x564e250, 0x564e336):
    indirect(pc, 0x5656bf0)
settings = int.from_bytes(span(0x163a560, 0x163a56b)[-4:], "little")
assert settings == 0x1020700
assert rel(0x1631bcc, b"\x0f\x84") == 0x1631d21
assert rel(0x1631d6c, b"\x0f\x84") == 0x1631ed0
assert span(0x1631b16, 0x1631b4c)[4] == ord("=")
span(0x1631d72, 0x1631e47)
indirect(0x1631e47, 0x162cee0)
span(0x1631ed0, 0x1631f00)
table = rel(0x166abb7, bytes.fromhex("488d15"))
for address, shift, edge in [(0x1631eda, 18, 0x1632c4d), (0x1631ef2, 35, 0x1632c55)]:
    indirect(address, 0x166abb0)
    index = int.from_bytes(span(address-4, address), "little")
    entry = table + 4*index
    case = table + int.from_bytes(span(entry, entry+4), "little", signed=True)
    code = span(case, case+6+(shift > 31))
    assert code[-6:] == bytes([0xc1, 0xe8, shift, 0x24, 1, 0xc3])
    assert not (settings >> shift & 1) and (settings ^ (1 << shift)) >> shift & 1
    assert rel(address+8, b"\x0f\x85") == edge
indirect(0x1631f8d, 0x1635940)
assert rel(0x1635a05, b"\xe8") == 0x1673b90
span(0x1635a0a, 0x1635a31)
assert span(0x1673dda, 0x1673dfe)[15] == 1
assert rel(0x163207a, b"\xe9") == 0x16344a0
span(0x16344a0, 0x16344e3)
msg = rel(0x1673d77, bytes.fromhex("488d35"))
fmt = span(msg, msg+76)
left, right = fmt[2:19].decode().strip(), fmt[21:76].decode()
print(left, right)
alias_ptr = rel(0x5658d67, bytes.fromhex("488d0d"))
alias = span(alias_ptr, alias_ptr+13).decode()
names = []
for row in json.loads((here.parent / "records.json").read_text(encoding="utf-8"))["options"]:
    pc = int(row["registration"], 16)
    indirect(pc, 0x1638840)
    name = row["longName"]
    names.append(name)
assert len(names) == 14 and alias not in names
cases = {}
for mode in ("run-validator", "run-non-validator"):
    prefix = "--chain=Testnet "+mode+" "
    for name in names+[alias]:
        if name.startswith("serve-"):
            for suffix in ("", "=true", "=false", "=="):
                result = str(name != "serve-info").lower()
                cases[prefix+"--"+name+suffix] = (result, result)
        for unknown in (name+"x", name[:-1]+"X"):
            assert unknown not in names+[alias]
            for suffix in ("", "=true"):
                for prior in ("", "--replica-cmds-style=X ", "--serve-info --serve-info "):
                    cases[prefix+prior+"--"+unknown+suffix] = (
                        "unknown", f"failed to parse hl-node args: {left}--{unknown}{right}")
lib = Path(sys.argv[1]) / "debug"
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "probe"
    sp.run(["rustc", "--edition=2024", here / "probe.rs", "-L", lib / "deps",
            "--extern", f"hl_node={lib}/libhl_node.rlib", "-o", exe], check=True)
    out = sp.check_output([exe], input="".join(a+"\n" for a in cases), text=True)
misses = [0, 0]
for (argv, expected), row in zip(cases.items(), out.splitlines(), strict=True):
    print(argv, repr(row))
    for i, (a,b) in enumerate(zip(row.split("\t"), expected, strict=True)):
        misses[i] += a != b
print(len(cases), "cases per parser, mismatches hl-node, node-runtime", misses)
assert not any(misses)
