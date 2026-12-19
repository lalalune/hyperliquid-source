"""Compare the existing SetGlobalAction directly against the separate capacity probe."""
import json
from pathlib import Path
import runpy
import sys

old = Path("research/work-items/RE-005-action-setglobal-drop-21d9280")
scope = runpy.run_path(str(old / "census.py"))
R, U, OBJ, frames, image = (scope[k] for k in ("R", "U", "OBJ", "frames", "image"))
DROP, TREE, RING, NEXT = (scope[k] for k in ("DROP", "TREE", "RING", "NEXT"))
doc = json.loads((old / "census.json").read_text())
rows = {r["start"]: r for r in doc["records"]}
blob = (old / "bodies.bin").read_bytes()


def collect(folder, units):
    funcs = {}
    for path in sorted((folder / f"n{units}").glob("*.rcgu.o")):
        if path.read_bytes()[:4] != b"\x7fELF":
            continue
        for s, b, ops in R.read_object(path)[0]:
            if any(word in s for word in ("..SetGlobalAction$GT$17", "BTreeMap", "VecDeque",
                                          "dying_next", "..GlobalPrices$GT$17")):
                funcs.setdefault(s, []).append((path, b, ops))
    assert not any("..GlobalPrices$GT$17" in s for s in funcs)
    sym, = [s for s in funcs if "set_global..SetGlobalAction$GT$17" in s and "drop_in_place" in s]
    if units == 16:
        (_, control, _), = funcs[sym]
        assert len(control) == 399 and control.hex() == doc["ordinary"]["body"]
        return control
    results = {}

    def walk(s, a):
        (path, b, ops), = funcs[s]
        row = rows[a]
        off = row["source_offset"]
        assert b == blob[off:off+row["end"]-a] and R.digest(b) == row["source_body_sha256"]
        assert [q for q, _ in ops] == row["relocations"]
        assert [[kind, R.short(v) if kind == "symbol" else None] for _, (kind, v) in ops] == row["refers"]
        assert R.compare(b, image.body(a), row["relocations"]) == row["comparison"]
        (_, text, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(path.read_bytes()), {len(b)})
                                        if r[0] == s]
        assert text == b and [cie.hex(), cfi.hex(), (lsda or b"").hex()] == [row[k] for k in ("cie", "cfi", "lsda")]
        if a != NEXT:
            assert U.compare(frames.get(a), frames.read, cie, cfi, lsda) == 0
        results[a] = (R.short(s), R.digest(b))
        for q, (_, ref) in ops:
            if q["kind"] == 4 and ref != "_Unwind_Resume":
                dest = image.operand(a, q["offset"])
                assert rows[dest]["symbol"] == R.short(ref)
                if dest not in results:
                    walk(ref, dest)

    walk(sym, DROP)
    assert set(results) == {DROP, TREE, RING, NEXT}
    return results


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 3:
        raise SystemExit("ordinary.py BUILD_A BUILD_B (assertions required)")
    a, b = map(Path, sys.argv[1:])
    assert a.resolve() != b.resolve() and R.digest(R.NODE.read_bytes()) == R.SHA == doc["target_sha256"]
    print("RE-005 #3912", R.SHA)
    for units in (7, 16):
        match = collect(a, units)
        assert match == collect(b, units)
        if units == 16:
            print("16 units control", len(match), R.digest(match))
        else:
            for addr, (name, digest) in match.items():
                row = rows[addr]
                print(units, hex(addr), name, row["end"]-addr, digest,
                      "fixed differences", len(row["comparison"]["non_relocation_difference_offsets"]))
