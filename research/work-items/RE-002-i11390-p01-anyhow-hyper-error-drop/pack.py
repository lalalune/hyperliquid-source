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

PREFIX = "node115-p01anyhow-"; REL = HERE.relative_to(ROOT).as_posix(); SHARD = "research/byte-windows/rust-core-p01-anyhow-hyper-error-drop.json"
SYM = "drop_in_place$LT$anyhow..error..ErrorImpl$LT$hyper..error..Error$GT$$GT$"
LABEL = ("core::ptr::drop_in_place::<anyhow::error::ErrorImpl<hyper::Error>> drop glue (anyhow 1.0.86, hyper 0.14): drops the "
         "captured std Backtrace LazyLock (0x1553950) and the boxed hyper error with its optional cause; referenced from the "
         "data slots %s (0x%x)")
TARGETS = {va: dict(symbol=SYM, component="foundation", dependency="rust-core", label=LABEL % (refs, va))
           for va, refs in ((0x14c5450, "0x63f9b80 and 0x63f9ba0"), (0x16cf2f0, "0x640a3b0 and 0x640a3d0"))}
sha = lambda b: hashlib.sha256(b).hexdigest()

def main(objdir):
    objs = sorted(glob.glob(objdir + "/release/deps/hl_hf_probe-*.o"))
    best = relmatch.run(objs, every=True, own=PREFIX, log=print)
    node = Node()
    taken = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    blob = bytearray(); recs = []; controls = []
    for va, want in TARGETS.items():
        assert not any(w["start"] < node.fde[va] and va < w["end"] for w in taken), "already registered"
        h = [x for x in best.get(va, []) if want["symbol"] in x["symbol"] and not x["differs"] and not x["unverified"]]
        assert h, "no relocation-qualified body"
        x = h[0]; body = bytes.fromhex(x["body"]); tgt = node.at(va, len(body))
        res = compare(body, tgt, x["relocations"]); assert res["relocation_qualified"]
        assert x["differs"] == 0 and x["unverified"] == 0
        recs.append({"id": PREFIX + "%x" % va, "start": va, "end": va + len(body), "symbol": x["symbol"], "demangled": x["demangled"],
                     "source_offset": len(blob), "source_body_sha256": sha(body), "target_body_sha256": sha(tgt), "comparison": res,
                     "relocations": x["relocations"], "resolution": x["resolution"]})
        blob += body
        print("match %x %d B raw_equal %d relocation fields %d equal %d differs %d unverified %d" % (va, len(body), res["raw_equal_bytes"], len(x["relocations"]), x["equal"], x["differs"], x["unverified"]))
        for y in best.get(va, []):
            if y is not x:
                controls.append({"start": va, "symbol": y["symbol"], "demangled": y["demangled"], "equal": y["equal"], "differs": y["differs"],
                                 "unverified": y["unverified"], "detail": [r["detail"] for r in y["resolution"] if r["outcome"] != "equal"]})
                print("control %x %s differs %d %s" % (va, y["demangled"][:90], y["differs"], controls[-1]["detail"]))
    return blob, recs, controls

if __name__ == "__main__":
    blob, recs, controls = main(sys.argv[1])
    (HERE / "bodies.bin").write_bytes(bytes(blob))
    doc = {"schema_version": 1, "work_item": REL, "target": "node115", "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
           "records": recs, "negative_controls": controls, "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    win = []
    for i, r in enumerate(recs):
        t = TARGETS[r["start"]]
        win.append({"id": r["id"], "label": t["label"], "component": t["component"], "dependency": t["dependency"], "target": "node115", "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                    "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"], "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
                    "source_kind": "rustc 1.95.0 post-ThinLTO compiler object (RE-002-i3929-p01-hyper-fork-client harness + anyhow 1.0.86 overlay, codegen-units 28)",
                    "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with a compiled body; every relocation field resolves equal",
                    "evidence": REL + "/windows.json", "relocations": {"path": REL + "/windows.json", "pointer": ["records", i, "relocations"]}})
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": win}, indent=1, sort_keys=True) + "\n")
    reg = ROOT / "research/byte-windows.json"; d = json.loads(reg.read_text())
    if SHARD not in d["shards"]: d["shards"].append(SHARD)
    for n in ("windows.json", "bodies.bin"): d["evidence_sha256"][REL + "/" + n] = sha((HERE / n).read_bytes())
    reg.write_text(json.dumps(d, separators=(",", ":"), sort_keys=True) + "\n")
