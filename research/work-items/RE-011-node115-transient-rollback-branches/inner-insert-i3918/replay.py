"""Place only actual Rust object relocation fields, checking all destinations."""
from pathlib import Path
import importlib.util
import sys
import struct
import tempfile

helper = Path(__file__).resolve().parents[1] / "inner-remove-i3918/replay.py"
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("removal", helper)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
base = 0x5be1fd0
expected = r.target(base, 0x5be222b, [(0x5be3a2c, base)])
print("target sha256", r.digest(expected))
relas = r.run("readelf", "-rW", r.B)
for slot, dest in [(0x64dfa78, 0x64ffe90), (0x64ec280, 0x5be12a0)]:
    line, = [x for x in relas.splitlines() if x.startswith(f"{slot:016x} ")]
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]
    print(line)
fde, = [x for x in r.run("readelf", "-wf", r.B).splitlines()
        if "pc=0000000005be12a0..0000000005be16db" in x]
print(fde)
constant = r.B.read_bytes()[0x450790:0x4507a0]
assert constant == struct.pack("<Qq", 0, -1)
print("target 0x450790", constant.hex())

# Retain the original loop candidate as an independently rebuilt negative.
source = r.S
with tempfile.TemporaryDirectory(dir="work") as tmp:
    r.S = Path(tmp) / "before"
    r.S.mkdir()
    for name in ["Cargo.lock", "Cargo.toml", "lib.rs"]:
        (r.S/name).write_bytes((source/name).read_bytes())
    (r.S/"vendor").symlink_to((source/"vendor").resolve())
    lanes = "".join(f"        state.write_u64(self.0[{i}]);\n" for i in range(4))
    loop = "        for lane in self.0 {\n            state.write_u64(lane);\n        }\n"
    original = (source/"remove.rs").read_text(encoding="utf-8").replace(lanes, loop)
    (r.S/"remove.rs").write_text(original, encoding="utf-8")
    before, _, _ = r.build(Path(tmp), "restore_slot")
    assert r.digest(before) == "feea4315eeb4881d459de0a33a19eb4904355bbd4053c8979330461cd93249a9"
    assert sum(a != b for a, b in zip(before, expected)) == 19
    print("loop candidate raw differences 19, seed relocation at +0x1b")
    r.S = source

fields = [(0x17, "GOTPCREL", "GLOBAL_SEED_STORAGE", 0x64dfa78, 4),
          (0x1b3, "PC32", ".LCPI0_0", 0x450790, 5),
          (0x232, "GOTPCREL", "reserve_rehash", 0x64ec280, 4)]


def place(raw, destinations):
    result = bytearray(raw)
    for (offset, _, _, _, bias), address in zip(fields, destinations, strict=True):
        assert result[offset:offset+4] == bytes(4)
        struct.pack_into("<i", result, offset, address - bias - base - offset)
    return result


for _ in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        raw, rel, obj = r.build(Path(tmp), "restore_slot")
        assert len(raw) == len(expected) == 603
        rows = [line.split() for line in rel if "R_X86" in line]
        for row, (offset, kind, symbol, _, bias) in zip(rows, fields, strict=True):
            assert int(row[0], 16) == offset and row[1] == "R_X86_64_" + kind
            name, addend = row[2].split("-")
            assert symbol in name and int(addend, 16) == bias
        sym, = [x for x in r.run("objdump", "-t", obj).splitlines() if x.endswith(" .LCPI0_0")]
        assert int(sym.split()[0], 16) == 0 and ".rodata.cst16" in sym
        cst = Path(tmp)/"constants"
        r.run("objcopy", "--dump-section", f".rodata.cst16={cst}", obj)
        assert cst.read_bytes()[:16] == constant
        print(sym, constant.hex())
        reserve, = [x for x in r.run("nm", "-S", obj).splitlines()
                    if x.endswith(rows[2][2].split("-")[0])]
        print("unmatched local reserve versus 1083 target bytes", reserve)
        differences = [i for i in range(len(raw)) if raw[i] != expected[i]]
        print("raw unequal offsets", differences)
        assert len(differences) == 10
        locations = [x[3] for x in fields]
        placed = place(raw, locations)
        r.controls(placed, expected)
        for i in range(3):
            wrong = locations.copy()
            wrong[i] += 8
            assert place(raw, wrong) != expected
        print("593/603 raw, 603/603 placed", r.digest(placed), "wrong destinations rejected 3")
