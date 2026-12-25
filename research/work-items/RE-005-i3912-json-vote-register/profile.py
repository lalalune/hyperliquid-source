"""Replay Register and its nested profile from the same object set."""
import json
from pathlib import Path
import runpy
import sys

if not __debug__:
    raise RuntimeError("comparison requires assertions")
P = Path(__file__).resolve().parent
s = runpy.run_path(str(P/"check.py"))
R, I = s["R"], s["I"]
a = 0x4120320
source = Path("research/work-items/RE-010-alt-trading-state-json-decoders")
record, = [r for r in json.loads((source/"census.json").read_text())["windows"] if r["start"] == a]
ref = (source/"bodies.bin").read_bytes()[record["offset"]:][:5809]
assert R.digest(ref) == record["body_sha256"]
doc = json.loads((P/"comparison.json").read_text())
print("node #115", R.SHA)
assert len(sys.argv) == 3
for kind, folder in zip(("wrapped", "profile"), sys.argv[1:], strict=True):
    functions = R.read_objects(Path(folder))
    ((name, b, ops),) = [(n, raw, fields) for n, raw, fields in functions
                    if any(k == "strings" and bytes.fromhex(v[0]) == b"struct CValidatorProfile with 6 elements"
                           for _, (k, v) in fields)]
    assert sum(n == name for n, _, _ in functions) == 1
    for reader, (_, raw, fields) in s["readers"](Path(folder)).items():
        assert [len(raw), R.digest(raw)] == doc["builds"]["candidate"][hex(reader)]
        if reader == 0x3f9da00:
            sites = [q["offset"] for q, (k, v) in fields if k == "symbol" and v == name]
            assert sites == [908, 1193] and all(I.operand(reader, off) == a for off in sites)
            print(kind, "Register", R.digest(raw), "profile operands", sites)
    print(kind, hex(a), len(b), R.digest(b), "target", R.digest(I.body(a)))
    if kind == "wrapped":
        assert len(b) == 5805
        continue
    assert b == ref
    assert [(q["offset"], q["kind"], q["addend"]) for q, _ in ops] == [
        (q["offset"], q["type"], q["addend"]) for q in record["relocations"]]
    assert all(R.refers(I, a, q["offset"], w) is not False for q, w in ops)
    m = R.compare(b, I.body(a), [q for q, _ in ops])
    assert m["relocation_qualified"] and m["raw_equal_bytes"] == 5306
    print("raw", m["raw_equal_bytes"], "fixed", m["equal_non_relocation_bytes"])
    string_sites = [q["offset"] for q, (k, v) in ops if k == "symbol" and "deserialize_string" in v]
    assert string_sites == [1837, 1931, 2422, 2835]
    for off in string_sites:
        assert I.operand(a, off) == 0x3fd60a0
        print("string call", hex(a+off-1), "to 0x3fd60a0")
