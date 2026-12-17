"""Build two ELF objects and place only compiler-emitted relocations."""
from pathlib import Path
import hashlib
import struct
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, "tools")
from fde_extents import sections, fde_extents

if not __debug__:
    raise SystemExit("assertions required")
root = Path(__file__).parent.relative_to(Path.cwd())
sha = lambda b: hashlib.sha256(b).hexdigest()
target = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(target) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(target), sys.version.split()[0])
for tool in ["rustc", "objdump", "nm"]:
    print(sp.check_output([tool, "--version"], text=True).splitlines()[0])
ends = {r["start"]: r["end"] for r in fde_extents(target)[1] if r["section"] == ".text"}


def section(data, name):
    s, = [s for s in sections(data) if s["name"] == name]
    return data[s["offset"]:s["offset"]+s["size"]]


def read(va, size):
    s, = [s for s in segments if s["address"] <= va and va+size <= s["address"]+s["size"]]
    off = va-s["address"]+s["offset"]
    return target[off:off+size]


segments = [s for s in sections(target) if s["flags"] & 2 and s["type"] != 8]
rel = {a:v for a,k,v in struct.iter_unpack("<QQq", section(target, ".rela.dyn")) if k == 8}
assert rel[0x64e6a78] == 0x3d1a200
print("incoming", hex(rel[0x64e6a78]))
for va, suffix, line, col in [
    (0x6476678, "l1/src/spot_meta.rs", 590, 25),
    (0x6493b30, "indexmap/src/map.rs", 762, 26),
    (0x647a850, "indexmap/src/map/core.rs", 59, 35),
    (0x647a958, "hashbrown-0.15.2/src/raw/mod.rs", 89, 9),
    (0x647a970, "hashbrown-0.15.2/src/raw/mod.rs", 1886, 29),
    (0x647a940, "hashbrown-0.15.2/src/raw/mod.rs", 88, 9),
]:
    record = read(va, 24)
    n, l, c = struct.unpack("<QII", record[8:])
    assert (l,c) == (line,col) and read(rel[va], n).endswith(suffix.encode())
    print(hex(va), record.hex(), suffix)
bounds, overflow = 0x64df620, 0x64df520
assert (rel[bounds], rel[overflow]) == (0x1680cbf, 0x1681da0)
plans = {
    "tick": (0x3d1a200, [0x47172c0, 0x3ed2180, 0x6476678, bounds, 0x6493b30, bounds]),
    "probe": (0x3ed2180, [0x647a958, overflow, 0x647a970, overflow,
                          0x647a850, bounds, 0x647a940, overflow]),
}


def check(obj, name, addr, placements):
    data = obj.read_bytes()
    sym, = [line.split() for line in sp.check_output(["nm","-S",obj],text=True).splitlines()
            if line.endswith(" tick" if name == "tick" else "E") and
            (name == "tick" or "5probe17h" in line)]
    sec = ".text."+sym[-1]
    raw = section(data, sec)
    native = read(addr, ends[addr]-addr)
    assert int(sym[0],16) == 0 and int(sym[1],16) == len(raw) == len(native)
    print(name, hex(addr), hex(ends[addr]), len(raw), sha(native), sha(raw))
    print("original", native.hex())
    print("object", raw.hex())
    print("raw differences", [i for i,(x,y) in enumerate(zip(raw,native)) if x != y])
    entries = sp.check_output(["objdump","-r","-j",sec,obj],text=True).splitlines()
    records = [r.split() for r in entries if "R_X86_64_" in r]
    assert len(records)*24 == len(section(data, ".rela"+sec))
    linked = bytearray(raw)
    offsets = []
    for (offset, kind, expr), dest in zip(records, placements, strict=True):
        i = int(offset,16)
        symbol, add = expr.split("-0x")
        assert int(add,16) == 4 and raw[i:i+4] == bytes(4)
        if dest in [bounds,overflow]:
            assert kind.endswith("_GOTPCREL") and raw[i-2:i] == bytes.fromhex("ff15")
            assert symbol.endswith("panic_bounds_check" if dest == bounds else "panic_const_add_overflow")
        elif dest in ends:
            assert kind.endswith("_PLT32") and raw[i-1] == 232
            assert ("6digest17h" if dest == 0x47172c0 else "5probe17h") in symbol
        else:
            assert kind.endswith("_PC32") and symbol.startswith(".data.rel.ro.")
            loc = section(data,symbol)
            assert len(loc) == 24
            print("local location", struct.unpack("<II",loc[16:]))
        print(offset, kind, expr, "=>", hex(dest))
        struct.pack_into("<i", linked, i, dest-addr-i-4)
        offsets.append(i)
    assert linked == native
    if name == "tick" and "--emit" in sys.argv:
        (root/"placed.bin").write_bytes(linked)
    for i in offsets+[0]:
        bad = linked.copy()
        bad[i] ^= 1
        assert bad != native
    print("placed", sha(linked), "matching", len(native), "mutations rejected", len(offsets)+1)


def compare(src):
    with tempfile.TemporaryDirectory(dir="work") as td:
        builds = []
        for i in range(2):
            obj = Path(td)/f"run{i}.o"
            args = ["rustc","--edition=2024","-O","-C","overflow-checks=yes",
                    "--crate-type=bin","-C","codegen-units=1","--emit=obj",str(src)]
            sp.run([*args,"-o",obj],check=True)
            builds.append(obj.read_bytes())
        assert builds[0] == builds[1]
        print(*args, "two identical objects", sha(builds[0]), "source", sha(src.read_bytes()))
        for name, (va, dests) in plans.items():
            check(obj, name, va, dests)


if __name__ == "__main__":
    compare(root/"tick.rs")
