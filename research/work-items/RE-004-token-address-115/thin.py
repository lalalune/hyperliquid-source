"""Alternate ThinLTO build, no registered credit. Compare distinct complete bodies."""
from census import DIGEST, HERE, ROOT, VA, Path, compare, fde_extents, json, sha, symbols, sys, word

image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
assert sha(image) == DIGEST
fdes = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
defs = {n: (code, rows) for n, code, rows, _, _ in symbols(Path(sys.argv[1]))}
root, = [n for n in defs if "10by_address" in n]
body, refs = defs[root]
assert len(body) == 337 and [r["offset"] for r in refs] == [44, 84, 147, 198, 250, 268, 325, 333]
assert refs[5]["kind"] == 4 and "driftsort_main" in refs[5]["symbol"]
calls = {VA: root, 0x3DCE6B0: refs[0]["symbol"], 0x3891330: refs[2]["symbol"],
         0x36F9990: refs[5]["symbol"]}
report = {"target_sha256": DIGEST, "credit": False, "functions": {}}
for va, symbol in calls.items():
    code, fields = defs[symbol]
    target = image[va-4096:fdes[va]["end"]-4096]
    entry = dict(fde=fdes[va], source_hex=code.hex(), target_hex=target.hex(),
                 symbol=symbol, fields=fields, source_length=len(code), target_length=len(target))
    if va in (VA, 0x3891330):
        assert len(code) + 1 == len(target)
        print(hex(va), len(code), "vs", len(target), "unequal extents")
    else:
        entry.update(compare(code, target, fields))
        assert entry["relocation_qualified"]
        entry["destinations"] = [hex(va + r["offset"] + 4 + word(target, r["offset"])) for r in fields]
        if va == 0x3DCE6B0:
            assert entry["destinations"] == [
                "0x64df480", "0x43bd910", "0x64768d8", "0x64df830", "0x64768d8",
                "0x64df830", "0x64df498", "0x64df4a0", "0x63f0a50"]
        print(hex(va), entry["raw_equal_bytes"], "/", len(code), "raw,", len(fields), "relocations")
    report["functions"][hex(va)] = entry
path = HERE / "thin.json"
data = (json.dumps(report, indent=2)+"\n").encode()
if sys.argv[2:] == ["--generate"]:
    path.write_bytes(data)
assert path.read_bytes() == data
print("ThinLTO diagnostics", sha(data))
