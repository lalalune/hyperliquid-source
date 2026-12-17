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
base = 0x5be2460
expected = r.target(base, base + 256, [(0x5be3a0c, 0x5be3340), (0x5be3355, base)])
print("target", r.digest(expected))
seed = 0x64dfa78
line, = [x for x in r.run("readelf", "-rW", r.B).splitlines() if x.startswith(f"{seed:016x} ")]
assert line.split()[2:] == ["R_X86_64_RELATIVE", "64ffe90"]
print(line)
for _ in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        raw, rel, obj = r.build(Path(tmp), "existing_slots")
        row, = [x.split() for x in rel if "R_X86" in x]
        assert int(row[0], 16) == 17 and row[1] == "R_X86_64_GOTPCREL"
        assert "GLOBAL_SEED_STORAGE" in row[2] and int(row[2].split("-")[1], 16) == 4
        assert raw[17:21] == bytes(4)
        diff = [i for i, (a, b) in enumerate(zip(raw, expected, strict=True)) if a != b]
        print("raw differences", diff)
        def place(slot):
            return raw[:17] + struct.pack("<i", slot - base - 21) + raw[21:]
        assert place(seed + 8) != expected
        r.controls(place(seed), expected)
        print("raw", 256-len(diff), "placed 256/256, adjacent slot rejected")
