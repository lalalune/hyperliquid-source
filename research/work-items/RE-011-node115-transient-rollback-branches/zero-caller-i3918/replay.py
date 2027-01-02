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

base = 0x5be3340
fields = [(0x16, "PLT32", "existing_slots", 0x5be2460),
          (0x30, "GOTPCREL", "GLOBAL_SEED_STORAGE", 0x64dfa78),
          (0x4a, "PLT32", "hash_slot", 0x5be2d40),
          (0x8b, "PLT32", "remove_hashed", 0x5be1140)]
edges = [(base+i-1, va) for i, kind, _, va in fields if kind == "PLT32"]
expected = r.target(base, base+189, [(0x5be3a0c, base), *edges])
print("target", r.digest(expected))
line, = [x for x in r.run("readelf", "-rW", r.B).splitlines() if x.startswith("00000000064dfa78 ")]
assert line.split()[2:] == ["R_X86_64_RELATIVE", "64ffe90"]
print(line)
image = r.B.read_bytes()
frames = r.run("readelf", "-wf", r.B).splitlines()
for start, size in [(0x5be2460, 256), (0x5be2d40, 188), (0x5be1140, 348)]:
    fde, = [x for x in frames if f"pc={start:016x}..{start+size:016x}" in x]
    print(fde, r.digest(image[start-4096:start-4096+size]))
print(r.run("objdump", "-Mintel", "-d", "--start-address=0x5be2d40", "--stop-address=0x5be2dfc", r.B))
pos = 0x5be2d40-4096
with open("research/work-items/RE-002-node115-thinlto-wave4-census/bodies.bin", "rb") as f:
    f.seek(656930)
    assert f.read(188) == image[pos:pos+188]
print("registered rust-core body equal 188/188")


def extract(obj, name):
    row, = [x for x in r.run("nm", "-S", obj).splitlines() if name in x]
    _, size, kind, sym = row.split()
    assert kind in ("t", "T")
    section = ".text." + sym
    path = obj.parent / name
    r.run("objcopy", "--dump-section", f"{section}={path}", obj)
    data = path.read_bytes()
    assert len(data) == int(size, 16)
    rows = [x.split() for x in r.run("objdump", "-r", "-j", section, obj).splitlines()
            if "R_X86" in x]
    print(row, r.digest(data), data.hex(), rows, sep="\n")
    return data, rows, sym


def place(raw, addresses):
    out = bytearray(raw)
    for (i, _, _, _), va in zip(fields, addresses, strict=True):
        assert out[i:i+4] == bytes(4)
        struct.pack_into("<i", out, i, va-base-i-4)
    return out


for _ in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        r.run("cargo", "rustc", "--offline", "--locked", "--release", "--manifest-path",
              r.S/"Cargo.toml", "--target-dir", tmp, "--", "--emit=obj", "-Crelocation-model=pie")
        obj, = sorted((Path(tmp)/"release/deps").glob("node115*.o"))
        raw, rows, _ = extract(obj, "erase_transient_slot")
        for row, (i, kind, name, dest) in zip(rows, fields, strict=True):
            assert int(row[0], 16) == i and row[1] == "R_X86_64_" + kind
            symbol, bias = row[2].split("-")
            assert int(bias, 16) == 4 and name in symbol
            if kind == "PLT32":
                code, deps, sym = extract(obj, name)
                assert symbol in (sym, ".text."+sym) and raw[i-1] == 232
                if name == "hash_slot":
                    print("local hash unmatched", len(code), "vs 188")
                    continue
                assert len(code) == {"existing_slots": 256, "remove_hashed": 348}[name]
                if name == "existing_slots":
                    dep, = deps
                    assert dep == ["0000000000000011", rows[1][1], rows[1][2]]
                    code = code[:17] + struct.pack("<i", 0x64dfa78-dest-21) + code[21:]
                else:
                    assert not deps
                assert code == image[dest-4096:dest-4096+len(code)]
        diff = [i for i, (a, b) in enumerate(zip(raw, expected, strict=True)) if a != b]
        print("raw differences", diff)
        locations = [x[3] for x in fields]
        r.controls(place(raw, locations), expected)
        for j in range(4):
            wrong = locations.copy()
            wrong[j] += 8
            assert place(raw, wrong) != expected
        print("raw", len(raw)-len(diff), "placed 189/189, rejected four wrong destinations")
