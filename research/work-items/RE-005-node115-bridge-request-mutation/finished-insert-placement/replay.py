"""RE-005 #3917. Static placement of rustc-generated dependency code."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, "tools")
from elf_index import sections

if not __debug__:
    raise SystemExit("assertions required")
here = Path(__file__).parent
probe = here / "probe.rs"
node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()


def sha(buf):
    return sha256(buf).hexdigest()


def run(*args):
    return subprocess.check_output(args, text=True)


digest = sha(image)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, sha(probe.read_bytes()), sys.version)
print(run("rustc", "+1.95.0", "-Vv"), run("readelf", "--version").splitlines()[0])
text = sections(image)


def at(va, size):
    sec, = [s for s in text if s["address"] <= va and va+size <= s["address"]+s["size"]
            and s["name"] in (".text", ".rodata", ".data.rel.ro")]
    off = va - sec["address"] + sec["offset"]
    return image[off:off+size]


def unique(lines, part):
    line, = [l for l in lines if part in l]
    return line


rel = run("readelf", "-Wr", node).splitlines()
for slot, target in [(0x64ead08, "455eba0"), (0x64df6b8, "1680e80"),
                     (0x648f368, "44f0e9"), (0x64e6660, "43bc3d0"),
                     (0x64df508, "memcpy@GLIBC_2.14"), (0x64df568, "memmove@GLIBC_2.2.5")]:
    row = unique(rel, f"{slot:016x}  ")
    print(row)
    if "@" in target:
        assert row.split()[2:] == ["R_X86_64_GLOB_DAT", "0000000000000000", target, "+", "0"]
    else:
        assert row.split()[2:] == ["R_X86_64_RELATIVE", target]
del rel
frames = run("readelf", "-wf", node).splitlines()
for va, end in [(0x4549930, 0x4549a35), (0x455eba0, 0x455ec44), (0x456f3b0, 0x456f6a6),
                (0x3ce0ac0, 0x3ce1074), (0x1680e80, 0x1680eac), (0x43bc3d0, 0x43bc434)]:
    print(unique(frames, f"pc={va:016x}..{end:016x}"), sha(at(va, end-va)))
del frames
assert sha(at(0x1680e80, 0x1680eac-0x1680e80)) == "28fc3434a04bb9e49d5a0164306a5c31abf6bce26425d99d27031ac1c9beb2e3"
call = at(0x3ce0d6c, 5)
assert call[0] == 232 and 0x3ce0d71 + int.from_bytes(call[1:], "little", signed=True) == 0x4549930
print("0x3ce0d6c", call.hex())

# Each reference specifies the relocation type, symbolic role and placement VA.
got = "R_X86_64_GOTPCREL"
pc = "R_X86_64_PC32"
wrap = ("R_X86_64_PLT32", "9wrap_copy17h", 0x456f3b0)
move = (got, "memmove", 0x64df568)
plans = [
    ("10insert_mut17h", 0x4549930, 261, [(got, "4grow17h", 0x64ead08), wrap, wrap,
      (pc, ".0.llvm.", 0x7d3dad), (pc, ".2.llvm.", 0x648f368), (got, "9panic_fmt", 0x64df6b8)]),
    ("4grow17h", 0x455eba0, 164, [(got, "8grow_one17h", 0x64e6660), move, (got, "memcpy", 0x64df508)]),
    ("9wrap_copy17h", 0x456f3b0, 758, [move]*9),
]


def build(directory):
    args = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Ccodegen-units=16",
            "-Coverflow-checks=yes", "--crate-type=rlib", "--emit=obj", probe]
    print(*args)
    run(*args, "--out-dir", directory)
    objects = [(f, sections(f.read_bytes())) for f in sorted(Path(directory).glob("*.o"))]
    results = []
    for token, va, size, plan in plans:
        (f, secs, section), = [(f, ss, s) for f, ss in objects for s in ss
                            if s["name"].startswith(".text.") and token in s["name"]]
        binary = f.read_bytes()
        symbols = run("readelf", "-Ws", f).splitlines()
        blocks = run("readelf", "-Wr", f).split("\n\n")

        def extract(name, typ):
            entry, = [l for l in symbols if l.endswith(" "+name) and typ in l.split()]
            print(entry)
            fields = entry.split()
            sec = secs[int(fields[6])]
            begin = sec["offset"] + int(fields[1], 16)
            return binary[begin:begin+int(fields[2])]

        name = section["name"][6:]
        raw = extract(name, "FUNC")
        assert len(raw) == section["size"] == size
        fix = unique(unique(blocks, "'.rela.eh_frame'").splitlines(), section["name"]+" + 0")
        frame = unique(run("readelf", "-wf", f).splitlines(), f"{int(fix.split()[0],16)-8:08x} ")
        print(fix, frame)
        assert frame.endswith(f"pc=0000000000000000..{size:016x}")
        block = unique(blocks, "'.rela"+section["name"]+"'")
        print(block)
        rows = [r.split() for r in block.splitlines() if "R_X86_" in r]
        if va == 0x4549930:
            datarel = unique(blocks, "'.rela.data.rel.ro."+rows[4][4]+"'")
            print(datarel)
            ptr, = [r.split() for r in datarel.splitlines() if "R_X86_" in r]
            assert ptr[2] == "R_X86_64_64" and int(ptr[0],16) == 0 and ptr[5:] == ["+", "0"]
            for symbol, addr, length in [(rows[3][4], 0x7d3dad, 19), (rows[4][4], 0x648f368, 24),
                                         (ptr[4], 0x44f0e9, 95)]:
                data = extract(symbol, "OBJECT")
                print(hex(addr), data.hex())
                assert len(data) == length and data == at(addr, length)
                for j in range(length):
                    edit = bytearray(data)
                    edit[j] ^= 1
                    assert edit != at(addr, length)
            print("138 data edits rejected")
        placed = bytearray(raw)
        fixes = []
        for r, (kind, role, dest) in zip(rows, plan, strict=True):
            pos = int(r[0], 16)
            assert r[2] == kind and role in r[4] and r[5:] == ["-", "4"]
            assert placed[pos:pos+4] == bytes(4)
            struct.pack_into("<i", placed, pos, dest-4-(va+pos))
            fixes.append(dict(offset=pos, symbol=r[4], type=kind, destination=hex(dest), addend=-4))
        target = at(va, size)
        equal = sum(x == y for x, y in zip(raw, target))
        print(hex(va), sha(raw), raw.hex(), equal, size)
        print("placed", sha(placed), placed.hex())
        assert placed == target
        for fix in fixes:
            edit = placed.copy()
            pos = fix["offset"]
            struct.pack_into("<i", edit, pos, int(fix["destination"],16)+8-4-(va+pos))
            assert edit != target
        print(len(fixes), "destination shifts rejected")
        results.append(dict(label=name, dependency="rust-alloc", va=hex(va), size=size,
                            compiler_sha256=sha(raw), unplaced_equal=equal, raw_equal=size,
                            target_sha256=sha(target), placed_sha256=sha(placed),
                            compiler_hex=raw.hex(), placed_hex=placed.hex(), relocations=fixes))
    assert results[0]["relocations"][0]["symbol"] == results[1]["label"]
    assert all(x["symbol"] == results[2]["label"] for x in results[0]["relocations"][1:3])
    return results


# Keep the alternative codegen outcome. A similar layout alone is insufficient.
with tempfile.TemporaryDirectory(dir="work") as directory:
    args = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Ccodegen-units=1",
            "-Coverflow-checks=yes", "--crate-type=rlib", "--emit=obj", probe]
    print(*args)
    run(*args, "--out-dir", directory)
    obj, = Path(directory).glob("*.o")
    symbols = run("readelf", "-Ws", obj)
    assert "10insert_mut17h" not in symbols
    print("no distinct insert_mut", unique([s for s in symbols.splitlines() if " FUNC " in s], "6insert17h"))

with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
    result = build(a)
    assert result == build(b)
print("two builds identical")
print(json.dumps(dict(node115=digest, probe_sha256=sha(probe.read_bytes()), bodies=result), sort_keys=True))
