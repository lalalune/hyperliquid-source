"""Pair setter 0x2bf2a60 / 0x54cf1b0 and its Vec collect 0x234d370 / 0x5b97860 in node #115 (issue 3920).

build.py --write OBJDIR      read a save-temps build of harness/, write bodies.bin and census.json
build.py --register         write the packet shard and pin the evidence digests
build.py --verify [--rebuild OBJDIR]

Windows are taken by symbol name, not by masked equality: the set_pair body has the node length but two
stores in another order, so it is registered as compared, not matched. The object reader, operand check
and byte comparison are those of RE-008-alt-state-decoders/census.py.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("alt_state_census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
CRATE = "dex_pair"
SETTER = "dex_pair::set_pair"
COLLECT = "<alloc::vec::Vec<&mut dex_pair::Pair> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<"
WANT = {
    0x234d370: (COLLECT, "foundation", "rust-alloc",
                "Vec<&mut Pair>::from_iter over once(field).chain(L1Map<[u64;22],Row 128B>::iter_mut().map(row.pair)), caller 0x2bf2a60 (0x234d370)"),
    0x2bf2a60: (SETTER, "dex-registry", None,
                "Four-way (f64,f64) pair setter: kind 0/2/3 one state field, kind 1 field +0x4088 and every L1Map(+0x4058) row pair, then recompute 0x2beecd0 (0x2bf2a60)"),
    0x54cf1b0: (SETTER, "dex-registry", None,
                "Four-way (f64,f64) pair setter, second state copy: same offsets, collect 0x5b97860, recompute 0x54cae80 (0x54cf1b0)"),
    0x5b97860: (COLLECT, "foundation", "rust-alloc",
                "Vec<&mut Pair>::from_iter over once(field).chain(L1Map<[u64;22],Row 128B>::iter_mut().map(row.pair)), caller 0x54cf1b0 (0x5b97860)"),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compiled(objdir):
    out = {}
    for p in census.objects(objdir, CRATE):
        obj = census.Obj(p)
        names = census.demangle([f[0] for f in obj.funcs])
        for fn, name in zip(obj.funcs, names):
            for prefix in (SETTER, COLLECT):
                if name == prefix or (prefix == COLLECT and name.startswith(prefix)):
                    out.setdefault(prefix, []).append((obj, fn))
    return out


def write(objdir):
    t = census.Target()
    found = compiled(objdir)
    pool, windows = bytearray(), []
    for a, (symbol, component, dependency, label) in sorted(WANT.items()):
        rows = [(o, f) for o, f in found.get(symbol, []) if len(f[1]) == t.fde[a] - a]
        assert len(rows) == 1, (hex(a), len(rows))
        obj, fn = rows[0]
        counts, bad = census.operand_check(t, obj, fn, a)[:2]
        assert not bad, (hex(a), bad)
        relocations = [{"offset": o, "type": k, "addend": x} for o, k, _, x in fn[2]]
        body, target = fn[1], t.read(a, t.fde[a] - a)
        result = census.byte_progress.compare(body, target, relocations)
        w = {"start": a, "end": t.fde[a], "component": component, "label": label, "symbol": symbol,
             "offset": len(pool), "body_sha256": sha(body), "target_body_sha256": sha(target),
             "raw_equal_bytes": result["raw_equal_bytes"], "relocation_qualified": result["relocation_qualified"],
             "operands": dict(sorted(counts.items())), "relocations": relocations}
        if dependency:
            w["dependency"] = dependency
        windows.append(w)
        pool += body
    document = {"target_sha256": census.SHA, "crate": CRATE, "windows_total": len(windows),
                "bytes_total": sum(w["end"] - w["start"] for w in windows),
                "raw_equal_bytes": sum(w["raw_equal_bytes"] for w in windows), "windows": windows}
    (HERE / "bodies.bin").write_bytes(pool)
    (HERE / "census.json").write_text(json.dumps(document, separators=(",", ":")) + "\n", encoding="utf-8")
    show(document)


def show(d):
    print(d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
    for w in d["windows"]:
        print(hex(w["start"]), w["end"] - w["start"], w["component"], w["raw_equal_bytes"],
              "qualified" if w["relocation_qualified"] else "differs", w["operands"])


def register():
    plan, d = json.loads((HERE / "plan.json").read_text(encoding="utf-8")), json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    rel, index_path = HERE.relative_to(ROOT).as_posix(), ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    shard = "research/byte-windows/" + plan["shard"]
    rows = []
    for i, w in enumerate(d["windows"]):
        row = {"id": plan["prefix"] + format(w["start"], "x"), "label": w["label"], "component": w["component"],
               "target": "node115", "start": w["start"], "end": w["end"], "target_body_sha256": w["target_body_sha256"],
               "source": {"path": rel + "/bodies.bin", "encoding": "binary", "offset": w["offset"],
                          "length": w["end"] - w["start"], "body_sha256": w["body_sha256"]},
               "source_kind": "first-party clean-room rebuild",
               "boundary_basis": "Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length",
               "evidence": rel + "/census.json",
               "relocations": {"path": rel + "/census.json", "pointer": ["windows", i, "relocations"]}}
        if "dependency" in w:
            row["dependency"] = w["dependency"]
        rows.append(row)
    (ROOT / shard).write_text(json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":")) + "\n", encoding="utf-8")
    if shard not in index["shards"]:
        index["shards"] = sorted(index["shards"] + [shard])
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][rel + "/" + name] = sha((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    print("registered", len(rows), "in", shard)


def verify(objdir=None):
    t = census.Target()
    d = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    pool = (HERE / "bodies.bin").read_bytes()
    assert len(d["windows"]) == d["windows_total"] == len(WANT)
    for w in d["windows"]:
        a, e = w["start"], w["end"]
        assert t.fde.get(a) == e and WANT[a][0] == w["symbol"], hex(a)
        body, target = pool[w["offset"]:w["offset"] + e - a], t.read(a, e - a)
        assert sha(body) == w["body_sha256"] and sha(target) == w["target_body_sha256"], hex(a)
        r = census.byte_progress.compare(body, target, w["relocations"])
        assert r["raw_equal_bytes"] == w["raw_equal_bytes"] and r["relocation_qualified"] == w["relocation_qualified"], hex(a)
    if objdir:
        found = compiled(objdir)
        for w in d["windows"]:
            assert any(sha(f[1]) == w["body_sha256"] for _, f in found.get(w["symbol"], [])), "rebuild differs " + hex(w["start"])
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
