"""Interpret selected #115 dispatcher blocks and both full callees offline."""
import importlib.util
import itertools
import json
import struct
import subprocess
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, "tools")
import x86_115 as x

spec = importlib.util.spec_from_file_location("once", here.parent/"resume-once/check.py")
o = importlib.util.module_from_spec(spec)
spec.loader.exec_module(o)
from replay import fdes

image = x.Image(o.data)
sp, owner, rows, out = x.STACK_TOP-0x1000, x.HEAP_BASE, x.HEAP_BASE+0x1000, x.HEAP_BASE+0x2000
assert fdes[0x2c47660] == 0x2c4d2e9


def build(folder, extra, cases):
    o.root = folder
    folder.mkdir()
    (folder/"build_mode.rs").write_bytes(Path("src/node115-base/src/build_mode.rs").read_bytes())
    fragment = (o.src/"resume.rs").read_text(encoding="utf-8").replace(
        "static LAZY_308: LazyLock<String> = LazyLock::new(String::new);",
        (o.src/"resume_arguments.rs").read_text(encoding="utf-8"))
    fragment = fragment.replace("#[cfg(test)]", "").replace("fn row(", "pub(super) fn row(")
    o.build(fragment)
    file = folder/"hip3_check.rs"
    file.write_text(file.read_text(encoding="utf-8").split("fn main()")[0]+extra+cases, encoding="utf-8")
    print("joined source", o.sha(file.read_bytes()))
    args = [*o.flags, "--extern", f"ext={folder}/libext.rlib", file]
    o.run(*args, "-o", folder/"owned")
    obj = folder/"joined.o"
    o.run(*args, "--emit=obj", "-o", obj)
    return obj


def machine(patches=None):
    m = x.Machine(image, patches)
    m.real = {0x2c4fa30, 0x2bee530}
    m.memory.statics[0x64f01d8] = 0  # Already initialized
    return m


def interpret(m, case, entry=0x2c4aa24, setup=None):
    asset, state, present = struct.unpack("<HBB", case[:4])
    address, answer = case[4:24], case[24:]
    index = asset//10000
    mem = m.memory
    mem.reset(0x4000)
    r = m.regs = [x.POISON]*16
    r[x.RSP], r[x.RBP], r[x.R14], r[x.R15] = sp, out, owner, asset
    mem.write(sp+0x20, 8, out)
    mem.write(sp+0x70, 8, 0)
    mem.put_bytes(sp+0x2bc, address)
    mem.write(owner+0x7c8, 8, rows)
    mem.write(owner+0x7d0, 8, 2)
    for i in range(2):
        mem.write(rows+i*0x510+0x378, 8, 0 if i else 1 << 63)
        mem.write(rows+i*0x510+0x468, 1, state)
    called = False

    def stake(cpu):
        nonlocal called
        assert not called and r[x.RSI] == owner and r[x.RCX] == 4
        assert mem.bytes_at(r[x.RDX], 20) == address
        called = True
        mem.put_bytes(r[x.RDI], answer)

    def remove(cpu):
        nonlocal present
        assert r[x.RDI] == rows+index*0x510+0x4c8
        assert mem.read(r[x.RSI], 8) == asset
        r[x.RAX], present = present, 0

    def drop(cpu):
        assert mem.read(r[x.RDI], 2) == 0x156

    m.calls = {0x2c59480: stake, 0x243fb20: remove, 0x44e0810: drop}
    if setup:
        setup(m)
    pc = entry
    for _ in range(500):
        if pc in (0x2c4aaf4, 0x2c4c3fe):
            assert r[x.RSP] == sp
            return mem.bytes_at(out, 128)+bytes([called, present])
        if pc not in m.cache:
            m.cache[pc] = x.decode(m.read_code, pc)
        pc = m.step(m.cache[pc])
    raise AssertionError("step limit")


def compare(folder, inputs, expected):
    got = subprocess.run([folder/"owned"], input=b"".join(inputs), capture_output=True, check=True).stdout
    print("cases", len(inputs), "inputs", o.sha(b"".join(inputs)), "oracle", o.sha(expected), "Rust", o.sha(got))
    assert got == expected
    assert len(got) == 130*len(inputs)


if __name__ == "__main__":
    inputs = [struct.pack("<HBB", asset, state, present)+((1 << bit) >> 1).to_bytes(20, "little")
              +struct.pack("<H", tag)+bytes((bit+i)%256 for i in range(110))
              for asset, state, present, bit, tag in itertools.product(
                  [0, 9999, 10000, 19999], range(4), range(2), [0, 1, 128, 129, 160], [0x1a2, 0x11a, 0xc5])]
    m = machine()
    expected = b"".join(interpret(m, c) for c in inputs)
    for pc, ins in sorted(m.cache.items()):
        print(hex(pc), m.read_code(pc, ins.size).hex(), ins.op)
    for at in [0x2c4aa44, 0x2c4aa63, 0x2c4aadc, 0x2c4fa6b, 0x2bee5a2]:
        old = m.read_code(at, 1)[0]
        mutant = machine({at: old ^ 1})
        i = next(i for i, c in enumerate(inputs) if interpret(mutant, c) != expected[130*i:130*i+130])
        print("rejected", hex(at), hex(old), i)
    obj = build(o.root, (o.src/"resume_dispatch.rs").read_text(encoding="utf-8"), (here/"cases.rs").read_text(encoding="utf-8"))
    compare(o.root, inputs, expected)
    import re
    row, = [line.split() for line in o.run("objdump", "-h", obj).splitlines()
            if ".text." in line and "7c0_hip3_check_308" in line]
    label, size, offset = row[1], int(row[2], 16), int(row[5], 16)
    raw = obj.read_bytes()[offset:offset+size]
    address = 0x2bee530
    target, _ = o.body(address)
    placed = bytearray(raw)
    block = o.run("objdump", "-r", obj).split("RELOCATION RECORDS FOR ["+label+"]:")[1].split("\n\n")[0]
    deps = []
    for line, dest in zip(block.splitlines()[2:], [
            0x44e0810, 0x243fb20, 0x64f01c0, 0x64f01c0, 0x64f01c0, 0x63fe250,
            0x63fe278, 0x64df9f0, 0x7d3212, 0x648c5f8, 0x648b9a8, 0x64df6a0,
            0x44e0810, 0x63f0a50, 0x64df4c0], strict=True):
        pos, kind, expr = line.split()
        pos = int(pos, 16)
        add = int(re.search(r"([+-]0x[0-9a-f]+)$", expr)[1], 16)
        assert kind in ("R_X86_64_PLT32", "R_X86_64_PC32", "R_X86_64_GOTPCREL")
        assert raw[pos:pos+4] == bytes(4)
        deps.append([pos, kind, expr, hex(dest)])
        struct.pack_into("<i", placed, pos, dest+add-address-pos)
    record = dict(target_sha256=o.sha(o.data), address=hex(address), label=label, size=size,
                  source_sha256=o.sha((o.root/"hip3_check.rs").read_bytes()), raw_sha256=o.sha(raw),
                  target_body_sha256=o.sha(target), raw_equal=raw == target, placed_equal=placed == target,
                  dependencies=deps)
    print(json.dumps(record))
    (o.root/"compiler.hex").write_text(raw.hex()+"\n", encoding="utf-8")
    (o.root/"body.json").write_text(json.dumps(record, indent=2)+"\n", encoding="utf-8")
    assert placed == target
