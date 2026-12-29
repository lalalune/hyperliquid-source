"""Link the Rust reader subgraph without rewriting object sections."""
import hashlib
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HARNESS = HERE.parent / "harness"
TEXT = (".fm", ".fj", ".sm", ".err", ".sj")
TABLES = (".tm", ".tj", ".tsm", ".tsj")
RUST = ["rustc", "+1.95.0"]
FLAGS = RUST + ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
                "-Csymbol-mangling-version=v0", "--crate-type=rlib"]
LLD = Path(subprocess.check_output(RUST + ["--print", "sysroot"], text=True).strip())
LLD /= "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def part(image, s):
    return image[s["offset"]:s["offset"] + s["size"]]


def rows(image, lo, hi):
    rela, = [s for s in sections(image) if s["name"] == ".rela.dyn"]
    return {a: (info, dest) for a, info, dest in struct.iter_unpack(
        "<QQq", part(image, rela)) if lo <= a < hi}


def compile_object(out):
    lib = out / "libbincode_fork.rlib"
    subprocess.run(FLAGS + ["--crate-name=bincode_fork", "-o", lib,
                            "z_forks/bincode-fork/src/lib.rs"], cwd=HARNESS, check=True)
    subprocess.run(FLAGS + ["--emit=obj", "--extern", f"bincode_fork={lib}",
                            "-o", out / "a.o", "caller_a.rs"], cwd=HARNESS, check=True)


def link(out, layout):
    (out / "map.ld").write_text(layout, encoding="utf-8")
    subprocess.run([LLD, "-flavor", "gnu", "-pie", "-e", "0", "--gc-sections",
                    "--no-relax", "-T", "map.ld", "-o", "probe", "a.o"], cwd=out, check=True)
    return (out / "probe").read_bytes()


def check(target, ends, obj, image, text, tables, layout):
    linked = {s["name"]: s for s in sections(image)}
    source = sections(obj)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    got = linked[".got"]
    lo = got["address"]
    hi = lo + got["size"]
    rel = rows(image, lo, hi)
    assert rel == rows(target, lo, hi) and len(rel) * 8 == hi - lo
    assert all(info == 8 for info, dest in rel.values())
    for slot, (_, dest) in sorted(rel.items()):
        print(hex(slot), "RELATIVE", hex(dest))
    starts = set()
    used = set()
    total = raw = 0
    for name in text + tables + (".got",):
        s = linked[name]
        a, n = s["address"], s["size"]
        original, = [r for r in sections(target) if r["type"] != 8 and
                     r["address"] <= a and a+n <= r["address"] + r["size"]]
        p = original["offset"] + a - original["address"]
        expected = target[p:p+n]
        actual = part(image, s)
        print(name, hex(a), n, original["name"], expected.hex())
        assert actual == expected, (name, actual.hex())
        if name in text:
            assert original["name"] == ".text" and ends[a] == a + n
            starts.add(a)
            fragment, = re.findall(r" " + re.escape(name) + r" .*?\.text\.\*([^*]+)\*", layout)
            candidates = [part(obj, r) for r in source if r["name"].startswith(".text.")
                          and fragment in r["name"] and r["size"] == n]
            before, = candidates
            diff = [i for i in range(n) if before[i] != actual[i]]
            print("object", before.hex(), "differences", diff)
            total += n
            raw += n - len(diff)
            ins = list(md.disasm(actual, a))
            assert sum(i.size for i in ins) == n
            for i in ins:
                if i.mnemonic == "call":
                    op, = i.operands
                    assert op.type == capstone.CS_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                    slot = i.address + i.size + op.mem.disp
                    print(hex(i.address), i.bytes.hex(), "call", hex(slot), hex(rel[slot][1]))
                    used.add(slot)
        elif name in tables:
            assert original["name"] == ".rodata" and n == 16
            print("arms", *(hex(a + x) for x in struct.unpack("<4i", actual)))
    assert used == set(rel) and all(dest in starts for _, dest in rel.values())
    print("text unlinked", raw, "linked", total, "calls use", len(used), "slots")


def main():
    if not __debug__:
        raise SystemExit("run without -O")
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(target) == SHA
    print(SHA, sys.version.split()[0], capstone.__version__)
    for cmd in [RUST + ["-Vv"], [LLD, "-flavor", "gnu", "--version"]]:
        print(subprocess.check_output(cmd, text=True).strip())
    ends = {r["start"]: r["end"] for r in fde_extents(target)[1]}
    layout = (HERE / "layout.ld").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for i in range(2):
            out = Path(tmp) / str(i)
            out.mkdir()
            compile_object(out)
            obj = (out / "a.o").read_bytes()
            image = link(out, layout)
            print(i, sha(obj), sha(image))
            if i == 0:
                first = obj, image
            else:
                assert first == (obj, image)
        check(target, ends, obj, image, TEXT, TABLES, layout)
        wrong = link(out, layout.replace("0x64e7f70", "0x64e7f78"))
        for name in TEXT + TABLES:
            x, y = [part(b, next(s for s in sections(b) if s["name"] == name))
                    for b in (image, wrong)]
            delta = [j for j in range(len(x)) if x[j] != y[j]]
            print("slot shift", name, delta)
            assert bool(delta) == (name in TEXT and name != ".err")
        print("PASS")


if __name__ == "__main__":
    main()
