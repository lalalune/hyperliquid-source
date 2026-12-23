"""Match the build.sh objects against node 115 and write bodies.bin, windows.json, the shard and the evidence pins.
pack.py DEPSDIR   (run from the repository root after build.sh OUT_DIR)"""
import glob, hashlib, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]
TOOLS = ROOT / "research/work-items/RE-002-i3929-rust-core-drop-layouts/tools"
sys.path.insert(0, str(TOOLS)); sys.path.insert(0, str(ROOT / "tools"))
import relmatch
from relnode import Node
from relobj import members
from byte_progress import compare, load_registry

PREFIX = "node115-p01axroute-"; REL = HERE.relative_to(ROOT).as_posix()
SHARD = "research/byte-windows/vendored-crates-p01-axum-into-route.json"
VA = 0x2dd6b50
MOV_EDI_32 = bytes([0xBF, 0x20, 0, 0, 0])
LABEL = ("axum 0.8.4 BoxedIntoRoute::from_handler into_route closure (|handler, state| Route::new(Handler::with_state(handler, state))), "
         "core::ops::function::FnOnce::call_once, for a 40-byte node handler closure (0x2dd6b50); compiled from axum source, handler capture types are "
         "stand-ins, so the handler drop glue callee and the route vtable reference differ")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main(deps):
    objs = sorted(glob.glob(deps + "/axroute-*.o"))
    best = relmatch.run(objs, every=True, own=PREFIX, log=print)
    node = Node()
    taken = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    assert not any(w["start"] < node.fde[VA] and VA < w["end"] for w in taken), "already registered"
    h = [x for x in best.get(VA, []) if x["demangled"] == "core::ops::function::FnOnce::call_once"]
    assert len(h) == 1, "expected one relocation-qualified body"
    x = h[0]; body = bytes.fromhex(x["body"]); tgt = node.at(VA, len(body))
    assert node.fde[VA] == VA + len(body), "complete FDE"
    res = compare(body, tgt, x["relocations"]); assert res["relocation_qualified"]
    print("match %x %d B raw_equal %d relocation fields %d equal %d differs %d unverified %d" % (VA, len(body), res["raw_equal_bytes"], len(x["relocations"]), x["equal"], x["differs"], x["unverified"]))
    for r in x["resolution"]:
        print("  field +%d %s %s" % (r["offset"], r["outcome"], r["detail"]))
    rec = {"id": PREFIX + "%x" % VA, "start": VA, "end": VA + len(body), "symbol": x["symbol"], "demangled": x["demangled"], "object": x["object"],
           "source_offset": 0, "source_body_sha256": sha(body), "target_body_sha256": sha(tgt), "comparison": res,
           "relocations": x["relocations"], "resolution": x["resolution"]}
    controls = []
    for ob in (o for p in objs for o in members(p)):
        for k, nm, cb, rels in ob.funcs():
            if nm.startswith("_ZN4core3ops8function6FnOnce9call_once") and cb != body and MOV_EDI_32 in cb:
                c = compare(cb, node.at(VA, len(cb)), [{"offset": o, "width": 4, "kind": t, "addend": a} for o, t, _, a in rels])
                row = {"symbol": nm, "length": len(cb), "relocation_qualified": bool(c["relocation_qualified"]),
                       "non_relocation_difference_offsets": c["non_relocation_difference_offsets"]}
                twin = compare(cb, node.at(0x2dd6ae0, len(cb)), [{"offset": o, "width": 4, "kind": t, "addend": a} for o, t, _, a in rels])
                row["at_2dd6ae0"] = {"fde_length": node.fde[0x2dd6ae0] - 0x2dd6ae0, "relocation_qualified": bool(twin["relocation_qualified"]), "raw_equal_bytes": twin["raw_equal_bytes"]}
                print("control at 2dd6ae0", row["at_2dd6ae0"])
                controls.append(row); print("control", nm, row["length"], row["relocation_qualified"], row["non_relocation_difference_offsets"])
    assert controls and not any(c["relocation_qualified"] for c in controls)
    return body, rec, controls


if __name__ == "__main__":
    body, rec, controls = main(sys.argv[1])
    (HERE / "bodies.bin").write_bytes(body)
    doc = {"schema_version": 1, "work_item": REL, "target": "node115", "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
           "records": [rec], "negative_controls": controls, "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(doc, indent=1) + "\n")
    win = [{"id": rec["id"], "label": LABEL, "component": "foundation", "dependency": "vendored-crates", "target": "node115",
            "start": rec["start"], "end": rec["end"], "target_body_sha256": rec["target_body_sha256"],
            "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": 0, "length": rec["end"] - rec["start"], "body_sha256": rec["source_body_sha256"]},
            "source_kind": "rustc 1.95.0 compiler object (cargo ThinLTO build of axum 0.8.4 with a modeled handler closure)",
            "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with a compiled body; 4 of 6 relocation fields resolve equal, 2 differ (handler drop glue and route vtable of the stand-in handler type)",
            "evidence": REL + "/windows.json", "relocations": {"path": REL + "/windows.json", "pointer": ["records", 0, "relocations"]}}]
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": win}, indent=1) + "\n")
    reg = ROOT / "research/byte-windows.json"; d = json.loads(reg.read_text())
    if SHARD not in d["shards"]:
        d["shards"].append(SHARD)
    for n in ("windows.json", "bodies.bin"):
        d["evidence_sha256"][REL + "/" + n] = sha((HERE / n).read_bytes())
    reg.write_text(json.dumps(d, separators=(",", ":")) + "\n")
