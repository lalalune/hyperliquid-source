"""RE-004 (#3913): UserFeeState visit_seq compared with node #115.

select.py --write OBJDIR   pick each unit body by demangled name from fresh ThinLTO objects, check them against the
                           target FDEs in UNITS with census.py operand_check, write bodies.bin and census.json
select.py [--rebuild OBJDIR]  replay census.json (census.py verify: extents, digests, a flipped byte per window);
                           with OBJDIR also require that fresh objects reproduce every body
Build: see README.md. No target execution.
"""
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
import byte_progress  # noqa: E402  (path set up by census)

UNITS = [
    ("UserFeeState", "fees", 949, [0x1810B60, 0x2F95C80, 0x47E8480],
     "::UserFeeState as serde_core::de::Deserialize>::deserialize::__Visitor as serde_core::de::Visitor>::visit_seq"),
]


def pick(objdir, typ, size, key):
    found = {}
    names = []
    for p in census.objects(objdir, "alt_state_decode"):
        obj = census.Obj(p)
        for fn in obj.funcs:
            if len(fn[1]) == size:
                names.append((fn[0], obj, fn))
    demangled = census.demangle([n for n, _, _ in names])
    for (raw, obj, fn), name in zip(names, demangled):
        if key in name:
            found.setdefault(fn[1], (name, obj, fn))
    assert len(found) == 1, (typ, len(found))
    return list(found.values())[0]


def write(objdir):
    t = census.Target()
    pool, windows = bytearray(), []
    for typ, comp, size, starts, key in UNITS:
        name, obj, fn = pick(objdir, typ, size, key)
        body, offset = fn[1], len(pool)
        pool += body
        for a in starts:
            assert t.fde.get(a) == a + size, hex(a)
            counts, bad, text = census.operand_check(t, obj, fn, a)
            assert not bad, (hex(a), bad)
            target = t.read(a, size)
            result = byte_progress.compare(body, target, census.rows_for(fn))
            assert result["relocation_qualified"], hex(a)
            print(hex(a), size, "B", typ, "raw-equal", result["raw_equal_bytes"], "operands", dict(sorted(counts.items())))
            windows.append({"start": a, "end": a + size, "component": comp, "dependency": None, "symbol": name[:400],
                            "offset": offset, "body_sha256": hashlib.sha256(body).hexdigest(),
                            "target_body_sha256": hashlib.sha256(target).hexdigest(),
                            "raw_equal_bytes": result["raw_equal_bytes"], "operands": dict(sorted(counts.items())),
                            "relocations": [{k: v for k, v in r.items() if k != "symbol"} for r in census.rows_for(fn)]})
    windows.sort(key=lambda w: w["start"])
    (HERE / "bodies.bin").write_bytes(pool)
    doc = {"target_sha256": census.SHA, "crate": "alt_state_decode", "windows_total": len(windows),
           "bytes_total": sum(w["end"] - w["start"] for w in windows),
           "raw_equal_bytes": sum(w["raw_equal_bytes"] for w in windows), "unique_bodies": len(UNITS),
           "not_selected": {}, "windows": windows}
    (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--write"]:
        write(args[1])
    d = census.verify(args[1] if args[:1] == ["--rebuild"] else None)
    print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
