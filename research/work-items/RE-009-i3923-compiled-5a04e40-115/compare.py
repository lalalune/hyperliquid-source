# SPDX-License-Identifier: MIT
"""RE-009 #3923. Compile complete apply.rs twice. Never link or execute."""
import hashlib
import inspect
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from capstone.x86 import X86_INS_MOVABS
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("enable assertions")
here = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else here.parents[2]
items = root / "research/work-items"
pair = items / "RE-009-i3923-apply-block-pair-115"
flag = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else items / "RE-009-i3923-115-5a04e40"
sys.path[:0] = [str(pair), str(flag)]
import verify as v
import replay as r

node = root / "artifacts/node/115/hl-node"
with node.open("rb") as f:
    digest = hashlib.file_digest(f, "sha256").hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
records = json.loads((pair / "records.json").read_text(encoding="utf-8"))["layouts"]
rust = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--crate-type=lib", "--emit=obj"]
new_cases = [
    r.CASES[2],
    ("expanded", 0, 6640, 0x52, 0x165, 0x15d, 0x139, 0x177, 0x1c, 0x129f, 0x13ee),
]


class Decoder:
    # The new wide build rematerializes the sentinel. The old interpreter
    # expects MOV and compares with an unsigned memory word.
    def disasm(self, data, va):
        for inst in decoder.disasm(data, va):
            if inst.id == X86_INS_MOVABS and not va and inst.address in (0x12cb, 0x12e2):
                assert inst.operands[1].imm % (1 << 64) == r.SENTINEL
                inst.operands[1] = Unsigned(inst.operands[1])
            yield inst


class Unsigned:
    def __init__(self, operand):
        self.type = operand.type
        self.imm = operand.imm % (1 << 64)


decoder = r.MD
decoder.mnemonic_setup(X86_INS_MOVABS, "mov")
r.MD = Decoder()
r.NODE = node


# Extend only the operand-presence predicate in the local projection.
source = inspect.getsource(v.project)
predicate = 'i.op_str.endswith(f" + {displacement:#x}]")'
assert source.count(predicate) == 1
alternate = """(i.mnemonic == "cmp" and displacement == 0x10f0 + shift
            and i.op_str == ("qword ptr [rdi + 0x1c60], rax" if shift
                             else "qword ptr [rcx + 0x10f0], rax"))"""
local = vars(v).copy()
exec(source.replace(predicate, predicate + " or " + alternate), local)


def compare(tmp, name, blob, case, baseline):
    rec = records[name]
    va, length, _ = v.LAYOUTS[name]
    with node.open("rb") as f:
        f.seek(va - 0x1000)
        native = f.read(length)
    target = v.project(native, name, rec["target"]["first_pad"])
    assert target == rec["target"]
    body, fields = v.extract(blob)[name]
    obj = v.uc.Object(blob)
    (section, offset, size), = [(s, o, n) for names, s, o, n in obj.functions() if name in names]
    pad = v.first_pad(obj.frame(section, offset), size)
    if not baseline:
        try:
            v.project(body, name, pad, fields)
        except ValueError as error:
            assert str(error) == "freeze comparison"
            print("original projection rejected", name, error)
        else:
            raise AssertionError("review original operand check")
    model = local["project"](body, name, pad, fields)
    v.equal_edges(target, model)
    old = (pair / (name + ".bin")).read_bytes()
    if baseline:
        assert body == old and model == rec["compiler"] and fields == rec["fields"]
    start = model["calls"]["post"] + 6
    at = target["calls"]["post"] + 5
    assert start == case[-2]
    assert [start-4, 9, -4, "post" + ("_wide" if name == "expanded" else "")] in fields
    # Compact through OR, expanded through SETNE before the split timing checks.
    width = 51 if name == "compact" else 44
    assert all(kind in (2, 4, 9) and (p+4 <= start or p >= start+width)
               for p, kind, _, _ in fields)
    x, y = native[at:at+width], body[start:start+width]
    diff = [i for i in range(width) if x[i] != y[i]]
    expected = {"compact": (40, 46), "expanded": (38, 39)}
    assert width - len(diff) == expected[name][int(not baseline)]
    assert model["stores"][-1][0] == case[-1]
    assert native[at-5] == 0xe8 and body[start-6:start-4] == bytes.fromhex("ff15")
    print(name, "target", length, "Rust", size, "calls", len(model["calls"]),
          "edges", sum(map(len, model["edges"].values())))
    print(hex(va+at), x.hex())
    print(hex(start), y.hex())
    print("equal", width-len(diff), "/", width, "different offsets", diff)
    if name == "compact" and not baseline:
        changes = [i for i in range(size) if old[i] != body[i]]
        assert len(changes) == 8 and fields == rec["fields"] and all(start <= i < start+width for i in changes)
        print("all changed section offsets", changes)
    (tmp / (name + ".bin")).write_bytes(body)
    r.DIGESTS[name] = model["sha256"]
    r.check(case, rows)


with tempfile.TemporaryDirectory() as folder:
    tmp = Path(folder)
    r.PAIR = tmp
    subprocess.run(rust + ["--edition=2021", "-O", flag / "oracle.rs", "-o", "oracle.o"],
                   cwd=tmp, check=True)
    with (tmp / "oracle.o").open("rb") as f:
        rows = list(struct.iter_unpack("<5Q", ELFFile(f).get_section_by_name(".rodata.CASES").data()))
    assert len(rows) == 36
    shutil.copyfile(items / "RE-009-node115-abci-maintenance-thread/probe/alloc.rs", tmp / "alloc.rs")
    src = (pair / "apply.rs").read_text(encoding="utf-8")
    line = "        let changed = frozen != self.state.freeze;\n"
    assert src.count(line) == 1
    for baseline in (True, False):
        print("baseline" if baseline else "candidate", digest)
        if baseline:
            for case in r.CASES[:2]:
                r.check(case, rows)
        else:
            src = src.replace(line, (here / "changed.rs").read_text(encoding="utf-8").split("\n", 1)[1])
        (tmp / "apply.rs").write_text(src, encoding="utf-8")
        subprocess.run(rust + ["--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                               "-Ccodegen-units=1", "-Crelocation-model=pie", "-Awarnings",
                               "apply.rs", "-o", "body.o"], cwd=tmp, check=True)
        for case in (r.CASES[2:] if baseline else new_cases):
            compare(tmp, case[0], (tmp / "body.o").read_bytes(), case, baseline)
