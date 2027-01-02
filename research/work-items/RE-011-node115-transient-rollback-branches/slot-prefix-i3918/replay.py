"""Bind the slot transition to the placed zero-old handler in the same PIE build."""
from pathlib import Path
import runpy
import tempfile

here = Path(__file__).resolve().parent
p = runpy.run_path(str(here.parent/"address-prefix-i3918/replay.py"))
r = p["r"]
z = runpy.run_path(str(here.parent/"zero-caller-i3918/replay.py"))
base = 0x5be2d40
body = r.target(base, base+188, [(0x5be3389, base), (0x5be33ca, 0x5be1140)])
print("capstone", p["cs"].__version__, "target", r.digest(body), body.hex())
states = p["compare"](body, slot=True)
assert [s[-1] for s in states] == [128]+[64]*64+[128]*64
for n, (lo, hi, acc, bits) in enumerate(states):
    assert (lo, hi) == (("d", 0) if 1 <= n <= 64 else ("c", "d"))

for trial in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        r.run("cargo", "rustc", "--offline", "--locked", "--release", "--manifest-path",
              r.S/"Cargo.toml", "--target-dir", tmp, "--", "--emit=obj", "-Crelocation-model=pie")
        obj, = sorted((Path(tmp)/"release/deps").glob("node115*.o"))
        parent, rows, _ = z["extract"](obj, "erase_transient_slot")
        raw, deps, name = z["extract"](obj, "hash_slot")
        assert not deps and len(raw) == 198
        assert r.digest(raw) == "54a3c58d5930dbe1502b6c2bef6ae5c96c693aacb6234583138de01d0b038323"
        for row, (off, kind, symbol, _) in zip(rows, z["fields"], strict=True):
            assert int(row[0], 16) == off and row[1] == "R_X86_64_"+kind
            dest, bias = row[2].split("-")
            assert symbol in dest and int(bias, 16) == 4
            if off == 0x4a:
                assert dest == ".text."+name
        assert z["place"](parent, [f[3] for f in z["fields"]]) == z["expected"]
        print(r.run("objdump", "-Mintel", "-d", "-j", ".text."+name, obj))
        assert p["compare"](raw, slot=True) == states
        if trial:
            assert first == raw
        first = raw

for offset, old, new, count in [(0x18, 65, 64, 1), (0x83, 64, 128, 64),
                                (0xaf+1, 128, 64, 65), (0x6a, 24, 16, 64)]:
    assert body[offset] == old, (offset, body[offset])
    code = p["decode"](body[:offset]+bytes([new])+body[offset+1:])
    delta = [n for n in range(129) if p["stores"](code, n, set(), slot=True) != states[n]]
    print("mutated", hex(offset), "changed prefixes", delta)
    assert len(delta) == count

print("129/129 slot stores equal, 198 vs 188 bytes, placed caller 189/189")
p["test_copy"](here)
