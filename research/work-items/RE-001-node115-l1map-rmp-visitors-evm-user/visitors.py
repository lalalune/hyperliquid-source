"""Match the MessagePack visitors of `L1Map` with #115.

visitors.py --write OBJDIR    search a harness build, write bodies.bin and census.json
visitors.py --register        add the stored windows to the registry
visitors.py --verify [--rebuild OBJDIR]

The object reader, the operand checks and the byte comparison are those of RE-008-alt-state-decoders/census.py.
This copy reads the crate name from plan.json and accepts the state module path of L1Map. This file selects `L1Map` visitors only and records, for every direct call, whether the compiled callee and the
target callee have the same size.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("alt_state_census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
CRATE = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))["crate"]
VISITOR = re.compile(r"^<<" + CRATE + r"::(?:state::)?L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<(.*)> as serde_core::de::Visitor>"
                     r"::(visit_map|visit_seq)::<&mut rmp_serde::")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sizes(objdir):
    """Symbol -> set of sizes over all post-ThinLTO objects of the harness."""
    out = {}
    for p in census.objects(objdir, CRATE):
        for name, body, *_ in census.Obj(p).funcs:
            out.setdefault(name, set()).add(len(body))
    return out


def callees(t, fn, start, size_of):
    """[equal, different, unknown] direct calls by callee size, without the map constructor, which differs (README)."""
    count = [0, 0, 0]
    for off, kind, sym, _ in fn[2]:
        if kind not in census.PC or t.read(start + off - 1, 1) != b"\xe8" or "16from_unique_rows" in sym.name:
            continue
        dest = start + off + 4 + struct.unpack("<i", t.read(start + off, 4))[0]
        have, want = t.fde.get(dest), size_of.get(sym.name)
        count[2 if have is None or not want else 0 if have - dest in want else 1] += 1
    return count


def label(row):
    types, method = VISITOR.match(row["symbol"]).groups()
    types = types.replace(CRATE + "::", "")
    equal, other, _ = row["callee_sizes"]
    tie = f"{equal} of {equal + other} measured callees have the compiled size; other value types of this layout are possible"
    return f"L1Map<{types}> MessagePack {method} ({row['start']:#x}) [{tie}]"


def write(objdir):
    t, hit, size_of = census.Target(), census.occupied(), sizes(objdir)
    found = census.candidates(t, objdir, CRATE)
    flat = [(a, o, f) for a in sorted(found) for o, f in found[a]]
    names = dict(zip([f[0] for _, _, f in flat], census.demangle([f[0] for _, _, f in flat])))
    pool, windows, where, skipped = bytearray(), [], {}, {"registered": 0, "operand": 0, "no duplicate-key text": 0}
    for a in sorted(found):
        rows = [(o, f) for o, f in found[a] if VISITOR.match(names[f[0]])]
        if not rows:
            continue
        if hit(a, t.fde[a]):
            skipped["registered"] += 1
            continue
        good = []
        for obj, fn in rows:
            counts, bad, text = census.operand_check(t, obj, fn, a)
            if not bad:
                good.append((callees(t, fn, a, size_of), names[fn[0]], fn, counts, text))
        if not good:
            skipped["operand"] += 1
            continue
        tied, name, fn, counts, text = min(good, key=lambda g: (g[0][1], -g[0][0], g[1]))
        if not any(b"duplicate key" in x for x in text):
            skipped["no duplicate-key text"] += 1
            continue
        body, target = fn[1], t.read(a, t.fde[a] - a)
        if body not in where:
            where[body] = len(pool)
            pool += body
        relocations = [{"offset": o, "type": k, "addend": x} for o, k, _, x in fn[2]]
        result = census.byte_progress.compare(body, target, relocations)
        assert result["relocation_qualified"]
        windows.append({"start": a, "end": t.fde[a], "component": "foundation", "dependency": None, "symbol": name[:400],
                        "offset": where[body], "body_sha256": sha(body), "target_body_sha256": sha(target),
                        "raw_equal_bytes": result["raw_equal_bytes"], "operands": dict(sorted(counts.items())),
                        "callee_sizes": tied, "also": sorted({g[1][:400] for g in good} - {name[:400]}), "relocations": relocations})
    document = {"target_sha256": census.SHA, "crate": CRATE, "windows_total": len(windows),
                "bytes_total": sum(w["end"] - w["start"] for w in windows),
                "raw_equal_bytes": sum(w["raw_equal_bytes"] for w in windows), "unique_bodies": len(where),
                "not_selected": skipped, "windows": windows}
    (HERE / "bodies.bin").write_bytes(pool)
    (HERE / "census.json").write_text(json.dumps(document, separators=(",", ":")) + "\n", encoding="utf-8")
    show(document)


def show(d):
    agree = sum(not w["callee_sizes"][1] for w in d["windows"])
    print(d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal", d["unique_bodies"], "bodies",
          agree, "with all callee sizes equal", d["not_selected"])


def register():
    plan, d = json.loads((HERE / "plan.json").read_text(encoding="utf-8")), json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    rel, index_path = HERE.relative_to(ROOT).as_posix(), ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    shard = "research/byte-windows/" + plan["shard"]
    path = ROOT / shard
    rows = []
    for i, w in enumerate(d["windows"]):
        rows.append({"id": f"{plan['prefix']}{w['start']:x}", "label": label(w), "component": w["component"], "target": "node115",
                     "start": w["start"], "end": w["end"], "target_body_sha256": w["target_body_sha256"],
                     "source": {"path": rel + "/bodies.bin", "encoding": "binary", "offset": w["offset"],
                                "length": w["end"] - w["start"], "body_sha256": w["body_sha256"]},
                     "source_kind": "first-party clean-room rebuild",
                     "boundary_basis": "Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length",
                     "evidence": rel + "/census.json",
                     "relocations": {"path": rel + "/census.json", "pointer": ["windows", i, "relocations"]}})
    path.write_text(json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":")) + "\n", encoding="utf-8")
    if shard not in index["shards"]:
        index["shards"] = sorted(index["shards"] + [shard])
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][f"{rel}/{name}"] = sha((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    print("registered", len(rows), "in", shard)


def verify(objdir=None):
    census.HERE = HERE
    d = census.verify(objdir)
    size_of = sizes(objdir) if objdir else None
    for w in d["windows"]:
        assert VISITOR.match(w["symbol"]), hex(w["start"])
    if objdir:
        print("rebuild reproduces", len(d["windows"]), "windows;", len(size_of), "compiled functions")
    show(d)
    return d


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="OBJDIR")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="OBJDIR")
    a = p.parse_args()
    if a.write:
        write(a.write)
    if a.register:
        register()
    if a.verify:
        verify(a.rebuild)
