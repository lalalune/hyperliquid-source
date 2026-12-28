"""pdi user refresh (inner update, Locus id check, two kind updates), node #115 0x2a88380 (issue 3920).

build.py --write OBJDIR      search a save-temps build of harness/, write bodies.bin and census.json
build.py --register         write the packet shard and pin the evidence digests
build.py --verify [--rebuild OBJDIR]

The object reader, operand checks and byte comparison are those of RE-008-alt-state-decoders/census.py.
A window is taken only when the compiled symbol is the named function and every relocated field of the
node body points at a function (operand_check reports no mismatch).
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
census.HERE = HERE
# The function is in the library crate pr_dex: its post-ThinLTO objects are <crate>-<hash>.<crate>.<hash>-cgu.N.rcgu.o
census.objects = lambda objdir, crate: sorted(Path(objdir).glob(crate + "-*." + crate + ".*-cgu.*.rcgu.o"))
CRATE = "pr_dex"
WANT = {0x2a88380: ("pr_dex::refresh", "dex-registry",
                    "pdi user refresh: inner update (0x2a83ef0), then if the id is in the L1Map<u64> at state +0x6c8 two kind updates through 0x2a8bc40 (kind 2, then kind 1 after GOT check 0x64e7180) (0x2a88380)")}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(objdir):
    t = census.Target()
    found = census.candidates(t, objdir, CRATE)
    pool, windows = bytearray(), []
    for a, (symbol, component, label) in sorted(WANT.items()):
        rows = found.get(a, [])
        names = census.demangle([f[0] for _, f in rows])
        good = [(o, f) for (o, f), n in zip(rows, names) if n == symbol and not census.operand_check(t, o, f, a)[1]]
        assert good, "no compiled body for " + hex(a)
        obj, fn = good[0]
        counts = census.operand_check(t, obj, fn, a)[0]
        relocations = [{"offset": o, "type": k, "addend": x} for o, k, _, x in fn[2]]
        body, target = fn[1], t.read(a, t.fde[a] - a)
        result = census.byte_progress.compare(body, target, relocations)
        assert result["relocation_qualified"]
        windows.append({"start": a, "end": t.fde[a], "component": component, "label": label, "symbol": symbol,
                        "offset": len(pool), "body_sha256": sha(body), "target_body_sha256": sha(target),
                        "raw_equal_bytes": result["raw_equal_bytes"], "operands": dict(sorted(counts.items())),
                        "relocations": relocations})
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
        print(hex(w["start"]), w["end"] - w["start"], w["component"], w["raw_equal_bytes"], w["operands"])


def register():
    plan, d = json.loads((HERE / "plan.json").read_text(encoding="utf-8")), json.loads((HERE / "census.json").read_text(encoding="utf-8"))
    rel, index_path = HERE.relative_to(ROOT).as_posix(), ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    shard = "research/byte-windows/" + plan["shard"]
    rows = []
    for i, w in enumerate(d["windows"]):
        rows.append({"id": plan["prefix"] + format(w["start"], "x"), "label": w["label"], "component": w["component"],
                     "target": "node115", "start": w["start"], "end": w["end"], "target_body_sha256": w["target_body_sha256"],
                     "source": {"path": rel + "/bodies.bin", "encoding": "binary", "offset": w["offset"],
                                "length": w["end"] - w["start"], "body_sha256": w["body_sha256"]},
                     "source_kind": "first-party clean-room rebuild",
                     "boundary_basis": "Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length",
                     "evidence": rel + "/census.json",
                     "relocations": {"path": rel + "/census.json", "pointer": ["windows", i, "relocations"]}})
    (ROOT / shard).write_text(json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":")) + "\n", encoding="utf-8")
    if shard not in index["shards"]:
        index["shards"] = sorted(index["shards"] + [shard])
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][rel + "/" + name] = sha((HERE / name).read_bytes())
    index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
    print("registered", len(rows), "in", shard)


def verify(objdir=None):
    d = census.verify(objdir)
    for w in d["windows"]:
        assert WANT[w["start"]][0] == w["symbol"], hex(w["start"])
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
