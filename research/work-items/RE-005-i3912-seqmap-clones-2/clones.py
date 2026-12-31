"""Match the out-of-line IndexMap clones of the state maps with #115.

clones.py --write OBJDIR --build NAME [--reset]   add the windows this build matches to bodies.bin and census.json
clones.py --register                             add the stored windows to the registry
clones.py --verify [--rebuild OBJDIR --build NAME]

NAME is the build configuration (README: family_d codegen units). Windows already stored keep their first build.

The object reader, the operand checks and the byte comparison are those of RE-008-alt-state-decoders/census.py.
Objects of the crate family_d are searched: it takes each SeqMap clone as a function pointer, so the IndexMap clone
is emitted out of line there. Only Clone code is selected; other matches of this build are not registered.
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
PLAN = json.loads((HERE / "plan.json").read_text())
SELECT = re.compile(r"^<(indexmap::map::IndexMap|family_b::exch::SeqMap)<.* as core::clone::Clone>::clone$|alloc::slice::SpecCloneIntoVec<|^<core::iter::adapters::cloned::Cloned<"
                    r"|^<alloc::vec::Vec<[^ ]*> as alloc::vec::spec_extend::SpecExtend<&")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def objects(objdir):
    return [Path(p) for c in PLAN["crates"] for p in sorted(glob.glob(f"{objdir}/*_bin-*.{c}-*.rcgu.o.rcgu.o"))]


def attribution(symbol):
    """(component, dependency) of the crate that holds the impl: alloc for slice clone_into, else the leading path."""
    if " as alloc::slice::SpecCloneIntoVec<" in symbol:
        return "foundation", "rust-alloc"
    head = re.sub(r"^[<\[&]*", "", symbol)
    for prefix, dep in (("core::", "rust-core"), ("alloc::", "rust-alloc"), ("indexmap::", "vendored-crates")):
        if head.startswith(prefix):
            return "foundation", dep
    if head.startswith("family_b::exch::SeqMap<") and head.endswith(" as core::clone::Clone>::clone"):
        return "foundation", "vendored-crates"
    m = re.match(r"family_b::(?:[a-z_0-9]+::)*([A-Za-z0-9_]+) as core::clone::Clone>::clone$", head)
    if m and m.group(1) in PLAN["first_party"]:
        return PLAN["first_party"][m.group(1)], None
    return None, None


def found(t, objdir):
    seen = {}
    for p in objects(objdir):
        obj = census.Obj(p)
        for fn in obj.funcs:
            name, body, rel = fn[:3]
            if len(body) < census.MIN_BYTES or any(k not in census.PC + census.GOT for _, k, _, _ in rel):
                continue
            masked = {o + i for o, *_ in rel for i in range(4)}
            if len(body) - len(masked) < census.MIN_UNMASKED:
                continue
            key = bytes(0 if i in masked else x for i, x in enumerate(body))
            for a in t.bylen.get(len(body), ()):
                b = bytearray(t.read(a, len(body)))
                for i in masked:
                    b[i] = 0
                if b == key:
                    seen.setdefault(a, []).append((obj, fn))
    return seen


def write(objdir, build, reset):
    t, hit = census.Target(), census.occupied()
    old = {"windows": []} if reset else json.loads((HERE / "census.json").read_text())
    have = {w["start"] for w in old["windows"]}
    pool = bytearray(b"" if reset else (HERE / "bodies.bin").read_bytes())
    where = {bytes(pool[w["offset"]:w["offset"] + w["end"] - w["start"]]): w["offset"] for w in old["windows"]}
    windows = list(old["windows"])
    hits = found(t, objdir)
    flat = [f for a in hits for _, f in hits[a]]
    names = dict(zip([f[0] for f in flat], census.demangle([f[0] for f in flat])))
    skipped = {"registered": 0, "operand": 0, "not clone code": 0, "stored by an earlier build": 0}
    for a in sorted(hits):
        rows = [(o, f) for o, f in hits[a] if SELECT.search(names[f[0]]) and attribution(names[f[0]])[0]]
        if not rows:
            skipped["not clone code"] += 1
            continue
        if a in have:
            skipped["stored by an earlier build"] += 1
            continue
        if hit(a, t.fde[a]):
            skipped["registered"] += 1
            continue
        good = []
        for obj, fn in rows:
            counts, bad, _ = census.operand_check(t, obj, fn, a)
            if not bad:
                good.append((names[fn[0]], fn, counts))
        if not good:
            skipped["operand"] += 1
            continue
        name, fn, counts = min(good, key=lambda g: g[0])
        comp, dep = attribution(name)
        body, target = fn[1], t.read(a, t.fde[a] - a)
        if body not in where:
            where[body] = len(pool)
            pool += body
        relocations = [{"offset": o, "type": k, "addend": x} for o, k, _, x in fn[2]]
        result = census.byte_progress.compare(body, target, relocations)
        assert result["relocation_qualified"]
        windows.append({"start": a, "end": t.fde[a], "component": comp, "dependency": dep, "symbol": name[:400], "build": build,
                        "offset": where[body], "body_sha256": sha(body), "target_body_sha256": sha(target),
                        "raw_equal_bytes": result["raw_equal_bytes"], "operands": dict(sorted(counts.items())),
                        "also": sorted({g[0][:400] for g in good} - {name[:400]}), "relocations": relocations})
    windows.sort(key=lambda w: w["start"])
    document = {"target_sha256": census.SHA, "crates": PLAN["crates"], "windows_total": len(windows),
                "bytes_total": sum(w["end"] - w["start"] for w in windows),
                "raw_equal_bytes": sum(w["raw_equal_bytes"] for w in windows), "unique_bodies": len(where),
                "not_selected": dict(old.get("not_selected", {}), **{build: skipped}), "windows": windows}
    (HERE / "bodies.bin").write_bytes(pool)
    (HERE / "census.json").write_text(json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n")
    show(document)


def show(d):
    print(d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal", d["unique_bodies"], "bodies",
          d["not_selected"])
    groups = {}
    for w in d["windows"]:
        k = (w["component"], w["dependency"] or "first-party", w["build"])
        n, b = groups.get(k, (0, 0))
        groups[k] = (n + 1, b + w["end"] - w["start"])
    for k in sorted(groups):
        print(" ", k[0], k[1], k[2], groups[k][0], "windows", groups[k][1], "bytes")


def label(w):
    s = w["symbol"].replace("family_b::", "")
    if s.startswith("<indexmap::map::IndexMap<alloc::string::String, serde_json::value::Value>"):
        return ("<indexmap::map::IndexMap<String, serde_json::Value, RandomState> as Clone>::clone (serde_json::Map, preserve_order) "
                "(%#x); its clone_into callee 0x5b51ac0 and Bucket::clone 0x5b4a330 are the registered String/Value clone code "
                "[RE-005-i3912-seqmap-clones-2, build %s]") % (w["start"], w["build"])
    if s.startswith("<exch::SeqMap<"):
        s = "harness newtype " + s + ", IndexMap::clone inlined"
    if s.startswith("<indexmap::map::IndexMap<") or s.startswith("harness newtype"):
        return ("<indexmap::map::IndexMap<K, V, RandomState> as Clone>::clone (%#x); harness instance %s; the bytes fix only the "
                "bucket size, not K and V [RE-005-i3912-seqmap-clones-2, build %s]") % (w["start"], s[:160], w["build"])
    return s[:200] + " (%#x)" % w["start"] + " [clone code of the recovered state types; RE-005-i3912-seqmap-clones-2, build " + w["build"] + "]"


def register():
    d = json.loads((HERE / "census.json").read_text())
    rel, index_path = HERE.relative_to(ROOT).as_posix(), ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text())
    shard = "research/byte-windows/" + PLAN["shard"]
    rows = []
    for i, w in enumerate(d["windows"]):
        row = {"id": PLAN["prefix"] + "%x" % w["start"], "label": label(w), "component": w["component"]}
        if w["dependency"]:
            row["dependency"] = w["dependency"]
        row.update(target="node115", start=w["start"], end=w["end"], target_body_sha256=w["target_body_sha256"],
                   source={"path": rel + "/bodies.bin", "encoding": "binary", "offset": w["offset"],
                           "length": w["end"] - w["start"], "body_sha256": w["body_sha256"]},
                   source_kind="first-party clean-room rebuild" if not w["dependency"] else "sysroot and published-crate rebuild",
                   boundary_basis="Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length",
                   evidence=rel + "/census.json",
                   relocations={"path": rel + "/census.json", "pointer": ["windows", i, "relocations"]})
        rows.append(row)
    (ROOT / shard).write_text(json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":"), sort_keys=True) + "\n")
    if shard not in index["shards"]:
        index["shards"] = sorted(index["shards"] + [shard])
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][f"{rel}/{name}"] = sha((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":"), sort_keys=True) + "\n")
    print("registered", len(rows), "in", shard)


def verify(objdir=None, build=None):
    t = census.Target()
    d = json.loads((HERE / "census.json").read_text())
    pool = (HERE / "bodies.bin").read_bytes()
    for w in d["windows"]:
        a, e = w["start"], w["end"]
        assert t.fde.get(a) == e, hex(a)
        body, target = pool[w["offset"]:w["offset"] + e - a], t.read(a, e - a)
        assert sha(body) == w["body_sha256"] and sha(target) == w["target_body_sha256"], hex(a)
        r = census.byte_progress.compare(body, target, w["relocations"])
        assert r["relocation_qualified"] and r["raw_equal_bytes"] == w["raw_equal_bytes"], hex(a)
        assert SELECT.search(w["symbol"]) and attribution(w["symbol"]) == (w["component"], w["dependency"]), hex(a)
    if objdir:
        hits = found(t, objdir)
        for w in [w for w in d["windows"] if w["build"] == build]:
            bodies = {sha(f[1]) for _, f in hits.get(w["start"], [])}
            assert w["body_sha256"] in bodies, hex(w["start"])
        print("rebuild", build, "reproduces", sum(w["build"] == build for w in d["windows"]), "windows")
    show(d)
    return d


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="OBJDIR")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="OBJDIR")
    p.add_argument("--build")
    p.add_argument("--reset", action="store_true")
    a = p.parse_args()
    if a.write:
        write(a.write, a.build, a.reset)
    if a.register:
        register()
    if a.verify:
        verify(a.rebuild, a.build)
