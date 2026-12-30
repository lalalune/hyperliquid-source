"""Five Action destructors and one of Hip3StarOperation, selected by codegen-unit partition and visible destructors."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
shared = runpy.run_path(str(PACKETS / "RE-005-i3912-json-action-readers/check.py"))
R, U, OBJ, frames, image, base = (shared[k] for k in ("R", "U", "OBJ", "frames", "image", "base"))
# start: configuration of run.sh, type, length
CASES = {
    0x230dfa0: ("builder", "Hip3StarOperation", 285), 0x2309b80: ("builder", "Action", 4242),
    0x2c97a00: ("payloads-7", "Action", 4192), 0x5632f20: ("payloads-8", "Action", 4379),
    0x5b1d0f0: ("raw-set", "Action", 4460), 0x3d8e910: ("raw", "Action", 4365),
}
CONTROLS = ("control-raw", "control-builder")
SLOTS = {"_rjem_sdallocx": (0x64df4a0, 0x635de30), "panic_in_cleanup": (0x64df4c0, 0x1680cab)}


def objects(folder, kind):
    rows = {}
    for path in sorted(folder.glob("*.rcgu.o")):
        if path.read_bytes()[:4] == b"\x7fELF":
            for s, b, fields in R.read_object(path)[0]:
                rows.setdefault(s, []).append((path, b, fields))
    name, = [s for s in rows if "drop_in_place" in s and f"..{kind}$GT$17" in s]
    (unit, b, fields), = rows[name]
    return (name, b, fields), unit, rows


def collect(prefix):
    accepted, details = {}, {}
    for a, (mode, kind, n) in CASES.items():
        item, unit, funcs = objects(Path(prefix + mode), kind)
        name, b, fields = item
        (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(unit.read_bytes()), {len(b)})
                                       if r[0] == name]
        assert raw == b and len(b) == n
        accepted[a] = item, "literals"
        edges = {}
        for q, (k, v) in fields:
            if q["kind"] == 4 and v != "_Unwind_Resume":
                d = image.operand(a, q["offset"])
                (_, x, ops), = [r for r in funcs[v] if r[0] == unit] or funcs[v]
                gap = None
                if len(x) == len(image.body(d)):
                    gap = len(R.compare(x, image.body(d), [r for r, _ in ops])["non_relocation_difference_offsets"])
                edges[str(q["offset"])] = [hex(d), R.short(v)[:120], len(x), len(image.body(d)), gap, R.digest(v.partition(".llvm.")[0].encode())[:16]]
        details[hex(a)] = dict(cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), edges=edges)
    records, blob = R.records(image, accepted, b"")
    control = []
    for mode in CONTROLS:
        for kind in ("Action", "Hip3StarOperation"):
            (_, b, _), _, _ = objects(Path(prefix + mode), kind)
            control.append([mode, kind, len(b), R.digest(b), sorted(hex(a) for a in CASES if len(b) == CASES[a][2])])
    return dict(R.pack(records), details=details, control=control), blob


def check(doc, blob):
    rows = R.unpack(doc)
    assert doc["target_sha256"] == R.SHA and [r["start"] for r in rows] == sorted(CASES)
    assert len(blob) == sum(n for *_, n in CASES.values()) and not R.reused(rows)
    print(R.SHA, R.measure(image, rows, blob))
    assert len(doc["control"]) == 4
    for row in doc["control"]:
        print("control", *row)
        assert not row[-1]
    bodies = {}
    for r in rows:
        a, rel = r["start"], r["relocations"]
        mode, kind, n = CASES[a]
        row, fr, target = doc["details"][hex(a)], frames.get(a), image.body(a)
        b = blob[r["source_offset"]:][:n]
        bodies[a] = b, rel
        assert f"..{kind}$GT$" in r["symbol"] and len(b) == fr["size"] == n == len(target)
        assert U.compare(fr, frames.read, *(bytes.fromhex(row[k]) for k in ("cie", "cfi", "lsda"))) == 0
        m = R.compare(b, target, rel)
        assert m["relocation_qualified"]
        print(hex(a), hex(a + n), kind, mode, "raw", m["raw_equal_bytes"], "fixed", m["non_relocation_bytes"],
              "fields", len(rel), "FDE", hex(fr["fde"]), "CFI and LSDA equal", len(row["lsda"]) // 2)
        total, tables, places = Counter(), [], {}
        for q, (k, v) in zip(rel, r["refers"], strict=True):
            d = image.operand(a, q["offset"])
            if k == "table":
                assert R.refers(image, a, q["offset"], (k, v)) and not R.refers(image, a, q["offset"], (k, v[::-1]))
                tables.append((hex(d), len(v)))
            elif q["kind"] == 9:
                slot, value = next(x for s, x in SLOTS.items() if s in v)
                assert d == slot and image.pointers[d] == value
                total["slot"] += 1
            elif v == "_Unwind_Resume":
                assert d == 0x63f0a50
                total["resume"] += 1
            else:
                e = row["edges"][str(q["offset"])]
                assert int(e[0], 16) == d and places.setdefault(e[5], d) == d
                state = "other length" if e[4] is None else "fixed gap" if e[4] else "qualified"
                total[state] += 1
                if e[4] != 0:
                    print("  callee", q["offset"], *e[:5])
        print("  tables", tables, "operands", dict(total))
        for p in (0, tables and rel[0]["offset"] - 1, n - 6):
            bad = bytearray(b)
            bad[p] ^= 1
            assert not R.compare(bad, target, rel)["relocation_qualified"]
        assert not U.same_text(b[:-1], bytes(n), target)
    for a, (b, rel) in bodies.items():
        hits = [hex(x) for x in CASES if len(b) == CASES[x][2]
                and R.compare(b, image.body(x), rel)["relocation_qualified"]]
        assert hits == [hex(a)]
    print("table, unwind, extent, mutation and cross-configuration controls passed")


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-aw-action-drop-units2-"
    count = R.register(image, R.unpack(doc))
    print("registered", count)
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    base["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", help="path prefix given to run.sh")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(args.build)
        if args.write:
            meta.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
            data.write_bytes(blob)
        assert json.loads(meta.read_text(encoding="utf-8")) == doc and data.read_bytes() == blob
    doc = json.loads(meta.read_text(encoding="utf-8"))
    check(doc, data.read_bytes())
    if args.register:
        register(doc)
