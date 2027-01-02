"""Match the IndexMap bucket clone_into instances of the harness with #115.

clonevd.py --write OBJDIR    search a harness build, write bodies.bin and census.json
clonevd.py --register        add the stored windows to the registry
clonevd.py --verify [--rebuild OBJDIR]

OBJDIR is target/release/deps of a build of harness/ with RUSTFLAGS="-C save-temps" (see README).
The object reader, the operand checks and the byte comparison are those of RE-008-alt-state-decoders/census.py.
"""
import argparse
import glob
import hashlib
import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("alt_state_census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
CRATE = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))["crate"]
SELECT = re.compile(r"^<\[T\] as alloc::slice::SpecCloneIntoVec<T,A>>::clone_into")
LABEL = ("<[indexmap::Bucket<K, V>] as alloc::slice::SpecCloneIntoVec>::clone_into, 64-byte bucket, V wraps a VecDeque ({start:#x}) "
         "[rebuilt from IndexMap<Key20, Queue(VecDeque<u64>)>, a layout stand-in: the node K (20-byte Copy key) and V (derived-Clone "
         "wrapper of a VecDeque of 8-byte items) are not identified; RE-001-i3912-p05-indexmap-clone-into-vecdeque]")


def objects(objdir, crate):
    return [Path(p) for p in sorted(glob.glob(f"{objdir}/{crate}-*.{crate}.*-cgu.*.rcgu.o"))]


census.objects = objects


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(objdir):
    t, hit = census.Target(), census.occupied()
    found = census.candidates(t, objdir, CRATE)
    flat = [f for a in sorted(found) for _, f in found[a]]
    names = dict(zip([f[0] for f in flat], census.demangle([f[0] for f in flat])))
    pool, windows, where, skipped = bytearray(), [], {}, {"registered": [], "operand": [], "other function": 0}
    for a in sorted(found):
        rows = [(o, f) for o, f in found[a] if SELECT.match(names[f[0]])]
        if not rows:
            skipped["other function"] += 1
            continue
        if hit(a, t.fde[a]):
            skipped["registered"].append(hex(a))
            continue
        good = [(names[f[0]], f, census.operand_check(t, o, f, a)) for o, f in rows]
        good = [(n, f, c) for n, f, (c, bad, _) in good if not bad]
        if not good:
            skipped["operand"].append(hex(a))
            continue
        name, fn, counts = min(good, key=lambda g: g[0])
        body, target = fn[1], t.read(a, t.fde[a] - a)
        if body not in where:
            where[body] = len(pool)
            pool += body
        relocations = [{"offset": o, "type": k, "addend": x} for o, k, _, x in fn[2]]
        result = census.byte_progress.compare(body, target, relocations)
        assert result["relocation_qualified"]
        windows.append({"start": a, "end": t.fde[a], "component": "foundation", "dependency": "rust-alloc", "symbol": fn[0],
                        "demangled": name[:400], "offset": where[body], "body_sha256": sha(body), "target_body_sha256": sha(target),
                        "raw_equal_bytes": result["raw_equal_bytes"], "operands": dict(sorted(counts.items())),
                        "relocations": relocations})
    document = {"target_sha256": census.SHA, "crate": CRATE, "windows_total": len(windows),
                "bytes_total": sum(w["end"] - w["start"] for w in windows),
                "raw_equal_bytes": sum(w["raw_equal_bytes"] for w in windows), "unique_bodies": len(where),
                "not_selected": skipped, "windows": windows}
    (HERE / "bodies.bin").write_bytes(pool)
    (HERE / "census.json").write_text(json.dumps(document, separators=(",", ":")) + "\n", encoding="utf-8")
    show(document)


def show(d):
    print(d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal", d["unique_bodies"], "bodies",
          [hex(w["start"]) for w in d["windows"]], d["not_selected"])


def register():
    plan, d = json.loads((HERE / "plan.json").read_text(encoding="utf-8")), json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    rel, index_path = HERE.relative_to(ROOT).as_posix(), ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    shard = "research/byte-windows/" + plan["shard"]
    rows = []
    for i, w in enumerate(d["windows"]):
        rows.append({"id": plan["prefix"] + format(w["start"], "x"), "label": LABEL.format(start=w["start"]), "component": w["component"],
                     "dependency": w["dependency"], "target": "node115", "start": w["start"], "end": w["end"],
                     "target_body_sha256": w["target_body_sha256"],
                     "source": {"path": rel + "/bodies.bin", "encoding": "binary", "offset": w["offset"],
                                "length": w["end"] - w["start"], "body_sha256": w["body_sha256"]},
                     "source_kind": "sysroot and published-crate rebuild",
                     "boundary_basis": "Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length",
                     "evidence": rel + "/census.json",
                     "relocations": {"path": rel + "/census.json", "pointer": ["windows", i, "relocations"]}})
    (ROOT / shard).write_text(json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":")) + "\n", encoding="utf-8")
    if shard not in index["shards"]:
        index["shards"] = sorted(index["shards"] + [shard])
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][f"{rel}/{name}"] = sha((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    print("registered", len(rows), "in", shard)


def verify(objdir=None):
    d = census.verify(objdir)
    for w in d["windows"]:
        assert w["demangled"].startswith("<[T] as alloc::slice::SpecCloneIntoVec<T,A>>::clone_into"), hex(w["start"])
    if objdir:
        print("rebuild reproduces", len(d["windows"]), "windows")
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
