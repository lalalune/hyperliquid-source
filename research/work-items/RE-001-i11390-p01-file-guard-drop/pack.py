"""Match the build.sh objects against node 115 and write bodies.bin, windows.json, the shard and the evidence pins.
pack.py OBJDIR   (run from the repository root after build.sh OBJDIR)"""
import glob, hashlib, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]
TOOLS = ROOT / "research/work-items/RE-002-i3929-rust-core-drop-layouts/tools"
sys.path.insert(0, str(TOOLS)); sys.path.insert(0, str(ROOT / "tools"))
import relmatch
from relnode import Node
from relobj import members
from byte_progress import compare, load_registry

PREFIX = "node115-p01guard-"; REL = HERE.relative_to(ROOT).as_posix(); SHARD = "research/byte-windows/node-runtime-p01-file-guard-drop.json"
TARGETS = {0x15ab1f0: "RemoveOnDrop"}
sha = lambda b: hashlib.sha256(b).hexdigest()

def main(objdir):
    objs = sorted(glob.glob(objdir + "/release/deps/app-*.o"))
    best = relmatch.run(objs, every=True, own=PREFIX, log=print)
    node = Node()
    taken = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    blob = bytearray(); recs = []; controls = []
    for va, want in TARGETS.items():
        assert not any(w["start"] < node.fde[va] and va < w["end"] for w in taken), "already registered"
        h = [x for x in best.get(va, []) if want in x["demangled"]]
        assert h, "no relocation-qualified body"
        x = h[0]; body = bytes.fromhex(x["body"]); tgt = node.at(va, len(body))
        res = compare(body, tgt, x["relocations"]); assert res["relocation_qualified"]
        assert x["differs"] == 0 and x["unverified"] == 0
        recs.append({"id": PREFIX + "%x" % va, "start": va, "end": va + len(body), "symbol": x["symbol"], "demangled": x["demangled"],
                     "source_offset": len(blob), "source_body_sha256": sha(body), "target_body_sha256": sha(tgt), "comparison": res,
                     "relocations": x["relocations"], "resolution": x["resolution"]})
        blob += body
        print("match %x %d B raw_equal %d relocation fields %d equal %d differs %d unverified %d" % (va, len(body), res["raw_equal_bytes"], len(x["relocations"]), x["equal"], x["differs"], x["unverified"]))
        for ob in (o for p in objs for o in members(p)):
            for k, nm, cb, rels in ob.funcs():
                if "ControlDiscard" in nm and "drop_in_place" in nm:
                    c = compare(cb, node.at(va, len(cb)), [{"offset": o, "width": 4, "kind": t, "addend": a} for o, t, _, a in rels]) if len(cb) == len(tgt) else None
                    row = {"symbol": nm, "length": len(cb), "relocation_qualified": bool(c and c["relocation_qualified"]),
                           "non_relocation_difference_offsets": c["non_relocation_difference_offsets"] if c else None}
                    controls.append(row); print("control", row["length"], row["relocation_qualified"], row["non_relocation_difference_offsets"])
    return blob, recs, controls

if __name__ == "__main__":
    blob, recs, controls = main(sys.argv[1])
    (HERE / "bodies.bin").write_bytes(bytes(blob))
    doc = {"schema_version": 1, "work_item": REL, "target": "node115", "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
           "records": recs, "negative_controls": controls, "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    win = []
    for i, r in enumerate(recs):
        win.append({"id": r["id"], "label": "core::ptr::drop_in_place::<T> for a node-runtime temp-file guard (0x15ab1f0): T holds a String path; its inlined Drop calls base::fu::remove_file_if_exists and drops the anyhow error (type name not in the binary)",
                    "component": "node-runtime", "dependency": "rust-core", "target": "node115", "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                    "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"], "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
                    "source_kind": "rustc 1.95.0 compiler object (cargo ThinLTO build of the RE-009 base::fu workspace plus main.rs)",
                    "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with a compiled body; every relocation field resolves equal",
                    "evidence": REL + "/windows.json", "relocations": {"path": REL + "/windows.json", "pointer": ["records", i, "relocations"]}})
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": win}, indent=1, sort_keys=True) + "\n")
    reg = ROOT / "research/byte-windows.json"; d = json.loads(reg.read_text())
    if SHARD not in d["shards"]: d["shards"].append(SHARD)
    for n in ("windows.json", "bodies.bin"): d["evidence_sha256"][REL + "/" + n] = sha((HERE / n).read_bytes())
    reg.write_text(json.dumps(d, separators=(",", ":"), sort_keys=True) + "\n")
