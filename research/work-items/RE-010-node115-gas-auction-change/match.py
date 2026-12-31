#!/usr/bin/env python3
"""Select, save and recheck windows with the comparator of RE-008-alt-state-decoders/census.py.

match.py [--packet DIR] --write OBJDIR    compare every post-ThinLTO harness function with all #115 unwind ranges
match.py [--packet DIR] --register        add the saved windows to the registry
match.py [--packet DIR] --verify [--rebuild OBJDIR]

plan.json names the symbols that may be credited and the component that owns them. Calls are recorded, not proven:
the target of every call is listed with the symbol our build calls there.
"""
import argparse
import collections
import glob
import hashlib
import importlib.util
import json
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / "RE-008-alt-state-decoders/census.py"
spec = importlib.util.spec_from_file_location("census", TOOL)
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
single = census.candidates


def objects(objdir, crate):
    part = re.compile(r"\.%s-[0-9a-f]+\." % re.escape(crate))
    return [Path(p) for p in sorted(glob.glob(f"{objdir}/*.rcgu.o.rcgu.o")) if part.search(Path(p).name)]


def candidates(t, objdir, crates):
    found = {}
    for crate in crates.split():
        for a, pairs in single(t, objdir, crate).items():
            found.setdefault(a, []).extend(pairs)
    return found


census.objects = objects
census.candidates = candidates


def limits(plan):
    census.MIN_BYTES = plan.get("min_bytes", 96)
    census.MIN_UNMASKED = min(64, census.MIN_BYTES // 2)


def calls(t, fn, start):
    out = []
    for offset, kind, sym, _ in fn[2]:
        if kind in census.PC and t.read(start + offset - 1, 1) in (b"\xe8", b"\xe9"):
            dest = start + offset + 4 + struct.unpack("<i", t.read(start + offset, 4))[0]
            out.append([offset, dest, sym.name or "section"])
    return out


def write(packet, objdir):
    t = census.Target()
    plan = json.loads((packet / "plan.json").read_text())
    limits(plan)
    hit = census.occupied()
    found = candidates(t, objdir, plan["crate"])
    flat = sorted({f[0] for pairs in found.values() for _, f in pairs})
    names = dict(zip(flat, census.demangle(flat)))
    pool, where, windows = bytearray(), {}, []
    skipped = collections.Counter()
    for a in sorted(found):
        if plan.get("only") and f"{a:#x}" not in plan["only"]:
            continue
        best = None
        for obj, fn in found[a]:
            rule = next((r for r in plan["select"] if re.search(r["symbol"], names[fn[0]])), None)
            if not rule:
                continue
            counts, bad, _ = census.operand_check(t, obj, fn, a)
            if bad:
                print("operand mismatch", hex(a), names[fn[0]][:120], bad[:3])
                skipped["operand check"] += 1
            elif best is None:
                best = rule, fn, counts
        if not best:
            skipped["no selected symbol"] += 1
            continue
        if hit(a, t.fde[a]):
            skipped["already registered"] += 1
            continue
        rule, fn, counts = best
        body, target = fn[1], t.read(a, len(fn[1]))
        if body not in where:
            where[body] = len(pool)
            pool += body
        rows = census.rows_for(fn)
        r = census.byte_progress.compare(body, target, rows)
        assert r["relocation_qualified"]
        windows.append({"start": a, "end": t.fde[a], "component": rule["component"], "dependency": rule["dependency"],
                        "symbol": names[fn[0]][:400], "offset": where[body],
                        "body_sha256": hashlib.sha256(body).hexdigest(),
                        "target_body_sha256": hashlib.sha256(target).hexdigest(),
                        "raw_equal_bytes": r["raw_equal_bytes"], "operands": dict(sorted(counts.items())),
                        "calls": calls(t, fn, a),
                        "relocations": [{k: v for k, v in x.items() if k != "symbol"} for x in rows]})
    (packet / "bodies.bin").write_bytes(pool)
    doc = {"target_sha256": census.SHA, "crate": plan["crate"], "windows_total": len(windows),
           "bytes_total": sum(w["end"] - w["start"] for w in windows),
           "raw_equal_bytes": sum(w["raw_equal_bytes"] for w in windows), "unique_bodies": len(where),
           "not_selected": dict(skipped), "windows": windows}
    (packet / "census.json").write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")
    for w in windows:
        print(hex(w["start"]), w["end"] - w["start"], "raw-equal", w["raw_equal_bytes"], w["operands"], w["symbol"][:170])
    print("windows", len(windows), "bytes", doc["bytes_total"], "not selected", doc["not_selected"])


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--packet", type=Path, default=HERE)
    p.add_argument("--write", metavar="OBJDIR")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="OBJDIR")
    a = p.parse_args()
    census.HERE = a.packet.resolve()
    if a.write:
        write(census.HERE, a.write)
    if a.register:
        census.register()
    if a.verify:
        limits(json.loads((census.HERE / "plan.json").read_text()))
        d = census.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
