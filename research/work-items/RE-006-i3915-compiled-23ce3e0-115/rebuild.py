# SPDX-License-Identifier: MIT
"""RE-006 #3915. Build objects only. Run from the repository root with -B."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
here = Path(__file__).resolve().parent
src = Path("research/work-items/RE-006-i3915-unlinks")
sys.path.insert(0, str(src.resolve()))
import bindings as b

c = b.c
start, end = 0x23ce3e0, 0x23d05fa
lookup, release, slot = 0x2a8b370, 0x4487db0, 0x64e5a48
records = json.loads((src/"bindings.json").read_text(encoding="utf-8"))["bindings"]
house = records["fdes"][hex(lookup)]
c.RUSTC += ["--target", "x86_64-unknown-linux-gnu"]


def compile_one(args, **kwargs):
    # One implicit jobserver token, no extra tokens for parallel CGUs.
    pipe = os.pipe()
    try:
        env = dict(os.environ, CARGO_MAKEFLAGS="-j --jobserver-auth=%d,%d" % pipe)
        subprocess.run(args, pass_fds=pipe, env=env, **kwargs)
    finally:
        for fd in pipe:
            os.close(fd)


def build(work):
    deps = work/"deps"
    c.subprocess = SimpleNamespace(run=compile_one)
    old, _, _, options = c.compile_crate(deps)
    assert old["cancel_perp"][0] == (src/"bodies.bin").read_bytes()[:8485]
    b.prepare(work, {"groups": []})  # no tests linked
    path = work/c.SOURCE/"lib.rs"
    base = path.read_text(encoding="utf-8")
    edit = b.substitution
    saved = edit(base, "let (core, original)", "let (core, original, saved)")
    saved = edit(saved, "(t.into_core(), 0)", "(t.into_core(), 0, false)")
    saved = edit(saved, "else { o.original })", "else { o.original }, side)")
    a = saved.index("if !SPOT && is_rest")
    z = saved.index("        true", a)
    saved = saved[:a] + (here/"release.rs").read_text(encoding="utf-8") + saved[z:]
    late = edit(saved, "user, saved,", "user, core.side,")
    flags = options["flags"]
    print("rustc", *c.RUSTC[1:], str(c.SOURCE/"lib.rs"), *flags,
          "-Awarnings -L dependency=DEPS --extern indexmap=DEPS/libindexmap.rlib --out-dir OUT")
    for label, code in (("baseline", base), ("late", late), ("saved", saved)):
        path.write_text(code, encoding="utf-8")
        out = work/label
        out.mkdir()
        compile_one([*c.RUSTC, str(c.SOURCE/"lib.rs"), *flags, "-Awarnings",
                     "-L", "dependency="+str(deps), "--extern",
                     "indexmap="+str(deps/"libindexmap.rlib"), "--out-dir", str(out)],
                    cwd=work, check=True)
        yield label, c.read_objects(out)[0]


def decode(label, raw, origin, spans):
    ins = c.disassemble(raw, origin)
    print(label, len(raw), c.sha(raw), "ins", len(ins), "calls", sum(i.mnemonic == "call" for i in ins))
    for i in ins:
        if any(a <= i.address <= z for a, z in spans):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    return {i.address: i for i in ins}


def mandatory(ins, sites):
    # Ordinary edges only. Removing any listed producer must cut off release.
    def reaches(skip):
        todo, seen = [min(ins)], set()
        while todo:
            pc = todo.pop()
            if pc == skip or pc in seen or pc not in ins:
                continue
            if pc == sites[-1]:
                return True
            seen.add(pc)
            i = ins[pc]
            if i.group(capstone.CS_GRP_JUMP):
                todo.append(i.operands[0].imm)
            if i.mnemonic not in ("jmp", "ret", "ud2"):
                todo.append(pc+i.size)
        return False

    assert reaches(None)
    for pc in sites[:-1]:
        assert not reaches(pc), hex(pc)
    print("mandatory before release", *(hex(pc) for pc in sites[:-1]))


def native():
    data = Path("artifacts/node/115/hl-node").read_bytes()
    print("RE-006 #3915 node115", c.sha(data))
    assert c.sha(data) == b.SHA
    elf = ELFFile(c.io.BytesIO(data))
    length, _, rel, span = struct.unpack_from("<IIiI", data, 0x11076c4)
    assert (length, 0x11076cc+rel, span) == (80, start, end-start)

    def code(va, n):
        off, = elf.address_offsets(va, n)
        return data[off:off+n]

    caller, = c.MD.disasm(code(0x23cdf16, 5), 0x23cdf16)
    assert caller.mnemonic == "call" and caller.operands[0].imm == start
    ins = decode("target", code(start, span), start, [
        (0x23cf564, 0x23cf591), (0x23cf9d6, 0x23cf9ed),
        (0x23cfa52, 0x23cfa90), (0x23d0274, 0x23d029c)])
    assert ins[0x23d0274].operands[0].imm == lookup
    assert c.rip(ins[0x23d029c], ins[0x23d029c].operands[0]) == slot
    matches = [r for r in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if r[0] == slot]
    assert matches == [(slot, 8, release)]
    placed = Path("research/work-items/RE-007-node115-agy-risk-relocation-fields/placed.bin")
    risk = code(release, 490)
    assert risk == placed.read_bytes()[639085:639575]
    print(hex(slot), "RELATIVE", hex(release), len(risk), c.sha(risk))
    mandatory(ins, [0x23cf564, 0x23cf58d, 0x23cf9e7, 0x23cfa52, 0x23cfa90,
                    0x23d0274, 0x23d0295, 0x23d029c])
    return ins, code(lookup, 139)


def check(label, functions, target, helper):
    body, rows = functions["cancel_perp"]
    before = records["unmatched_finalizers"]["cancel_perp"]
    if label == "baseline":
        assert body == (src/"helper-unplaced.bin").read_bytes()[1920:1920+8495]
        assert c.sha(body) == before["original"]
    raw, fields = functions[house["name"]]
    assert c.sha(raw) == house["original"] and len(fields) == 8
    placed = bytearray(raw)
    for r, ref in zip(fields, house["fields"]):
        assert r.items() <= ref.items()
        pos = r["offset"]
        struct.pack_into("<i", placed, pos, ref["destination"]+r["addend"]-lookup-pos)
    assert placed == helper
    print("house_mut", len(helper), c.sha(helper), "RELA", len(fields), "caller RELA", len(rows))
    h, = [r for r in rows if r["name"] == house["name"]]
    r, = [r for r in rows if "release" in r["name"]]
    print(h, r)
    assert (h["kind"], h["addend"], r["addend"]) == (4, -4, -4)
    first = h["offset"]-1
    last = r["offset"]-(2 if r["kind"] == 9 else 1)
    spans = [(first-42, last)]
    if label != "baseline":
        spans += [(0x11, 0x16), (0x65, 0x65), (0x1131, 0x1165),
                  (0x15ce, 0x1619), (0x1672, 0x1680), (0x16de, 0x16e9)]
    ins = decode(label, body, 0, spans)
    assert ins[first].mnemonic == ins[last].mnemonic == "call"
    assert ins[first].bytes == b"\xe8"+bytes(4)
    if label == "baseline":
        assert r["kind"] == 4 and ins[last].size == 5
        print("baseline PLT32 wrapper, no release GOT operand")
        return
    assert r["name"] == "perp_release" and r["kind"] == 9
    assert ins[last].bytes == b"\xff\x15"+bytes(4)
    # Place this instruction alone at its observed VA, never the enclosing body.
    def bind(dest):
        return ins[last].bytes[:2] + struct.pack("<i", dest+r["addend"]-(0x23d029c+2))

    native_call = target[0x23d029c].bytes
    assert bind(slot) == native_call and bind(slot+8) != native_call
    print("site only", bind(slot).hex(), "neighbor rejected", bind(slot+8).hex(),
          "lookup-to-release delta", last-first, "target", 40)
    if label == "late":
        assert ins[0x1cbd].op_str == "rbp, qword ptr [rsp + 0x150]"
        assert ins[0x1ce9].op_str == "ebp, 0x10" and ins[0x1cf7].op_str == "ecx, ebp"
        print("negative control: side from +0x152 despite identical placed call")
        return
    assert ins[0x1ce1].bytes == target[0x23d028d].bytes
    assert ins[0x1672].op_str == "eax, byte ptr [rsp + 0x152]"
    assert ins[0x16e3].op_str == "byte ptr [rax + rcx + 0x4c], dl"
    assert [x["name"] for x in rows if x["offset"] in (0x15e1, 0x1615)] == ["memcpy"]*2
    assert ins[0x1139].op_str == "esi, byte ptr [rcx + 0xd2]"
    assert ins[0x115b].op_str == "qword ptr [rsp + 0x38], rsi"
    assert ins[0x1ce9].op_str == "rcx, qword ptr [rsp + 0x38]"
    mandatory(ins, [0x1139, 0x115b, 0x15df, 0x1613, 0x1672, 0x167a, 0x16de,
                    0x16e3, first, 0x1ce1, 0x1ce9, last])
    print("saved release +0x38, removed event +0x152 -> +0x58 -> event+0x4c")


if __name__ == "__main__":
    print("python", sys.version.split()[0], "capstone", capstone.__version__, "elftools", elftools.__version__)
    print(subprocess.check_output(c.RUSTC[:2]+["-vV"], text=True).strip())
    target, helper = native()
    with tempfile.TemporaryDirectory() as tmp:
        for label, functions in build(Path(tmp)):
            check(label, functions, target, helper)
