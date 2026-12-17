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

base = 0x5be1e70
expected = r.target(base, 0x5be1fc5, [(0x5be37c8, base), (0x5be3a2c, 0x5be1fd0)])
print("target", r.digest(expected))
fields = [(0x14, "GLOBAL_SEED_STORAGE", 0x64dfa78, 0x64ffe90),
          (0x149, "reserve_rehash", 0x64e6d78, 0x5be16e0)]
relas = r.run("readelf", "-rW", r.B).splitlines()
for offset, name, slot, dest in fields:
    line, = [x for x in relas if x.startswith(f"{slot:016x} ")]
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]
    assert base + offset + 4 + struct.unpack_from("<i", expected, offset)[0] == slot
    print(line)
frame, = [x for x in r.run("readelf", "-wf", r.B).splitlines()
          if "pc=0000000005be16e0..0000000005be1b1b" in x]
print(frame)


def place(raw, shift=None):
    result = bytearray(raw)
    for i, _, slot, _ in fields:
        assert raw[i:i+4] == bytes(4)
        struct.pack_into("<i", result, i, slot + (8 if i == shift else 0) - base - i - 4)
    return result


for _ in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        raw, rel, obj = r.build(Path(tmp), "address_entry")
        rows = [x.split() for x in rel if "R_X86" in x]
        for row, (offset, name, _, _) in zip(rows, fields, strict=True):
            assert int(row[0], 16) == offset and row[1] == "R_X86_64_GOTPCREL"
            symbol, bias = row[2].split("-")
            assert name in symbol and int(bias, 16) == 4
            assert place(raw, offset) != expected
        reserve, = [x for x in r.run("nm", "-S", obj).splitlines() if x.endswith(symbol)]
        print("local reserve unmatched vs 1083", reserve)
        diff = [i for i, (a, b) in enumerate(zip(raw, expected, strict=True)) if a != b]
        print("raw differences", diff)
        r.controls(place(raw), expected)
        print("raw", len(raw)-len(diff), "placed 341/341, two wrong slots rejected")
