"""Match the build.sh objects against node 115 and write bodies.bin, bodies.json, windows.json and the shard.
pack.py OBJDIR   (run from the repository root). select.json names, for each #115 start to register, the compiled
body that must match it (a substring of the demangled symbol), the window label and, optionally, stand_in_callees:
callees whose compiled body is a declared stand-in, and optionally component and dependency (null: first-party, no
dependency tag; default foundation and rust-core or rust-alloc). A relocation to such a callee may differ from the #115 callee
body (relmatch outcome "differs") only if its #115 destination starts a complete FDE, directly or through a GOT slot
whose R_X86_64_RELATIVE target starts one; every other relocation must
resolve equal or unverified."""
import collections, glob, hashlib, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE / "tools")); sys.path.insert(0, str(ROOT / "tools"))
import relmatch
from relnode import Node
from byte_progress import compare, load_registry

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



PREFIX = "node115-p07bfee-"; REL = str(HERE.relative_to(ROOT)); SHARD = "research/byte-windows/action-dispatch-p07-builder-fee.json"
sha = lambda b: hashlib.sha256(b).hexdigest()


def main(objdir):
    sel = {int(k, 16): v for k, v in json.load(open(HERE / "select.json"), object_pairs_hook=_strict_object_pairs_263_2304).items()}
    best = relmatch.run(sorted(glob.glob(objdir + "/objs/*.o")), every=True, own=PREFIX, log=lambda *a: None)
    node = Node()
    taken = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    blob = bytearray(); bodies = {}; recs = []; rejected = []
    for va in sorted(sel):
        if any(w["start"] < va + 1 and va < w["end"] for w in taken):
            rejected.append({"start": hex(va), "why": "already registered by another packet"}); continue
        stand = sel[va].get("stand_in_callees", [])
        def ok(x):
            for r in x["resolution"]:
                if r["outcome"] == "differs" and not (any(c in r["detail"] for c in stand) and (r["field_target"] in node.fde or node.ptr.get(r["field_target"]) in node.fde)):
                    return False
            return True
        h = [x for x in best.get(va, []) if sel[va]["body"] in x["demangled"] and ok(x)]
        if not h:
            rejected.append({"start": hex(va), "why": "no relocation-qualified body of the selected type"}); continue
        x = h[0]; body = bytes.fromhex(x["body"]); tgt = node.at(va, len(body))
        res = compare(body, tgt, x["relocations"])
        if not res["relocation_qualified"]:
            rejected.append({"start": hex(va), "why": "compare failed"}); continue
        bysym = collections.defaultdict(set)
        for r in x["resolution"]: bysym[r["symbol"] or r["detail"]].add(r["field_target"])
        if any(len(v) > 1 for v in bysym.values()):
            rejected.append({"start": hex(va), "why": "one symbol, two destinations"}); continue
        if x["symbol"] not in bodies:
            bodies[x["symbol"]] = {"symbol": x["symbol"], "demangled": x["demangled"], "object": x["object"], "offset": len(blob), "length": len(body), "body_sha256": sha(body)}
            blob += body
        b = bodies[x["symbol"]]
        dests = [{"offset": r["offset"], "symbol": r["symbol"], "field_target": hex(r["field_target"]), "fde_start": r["field_target"] in node.fde,
                  "relmatch": r["outcome"], "detail": r["detail"][:200], **({"got_target": hex(node.ptr[r["field_target"]])} if r["field_target"] in node.ptr else {})} for r in x["resolution"]]
        comp = sel[va].get("component", "foundation")
        dep = sel[va].get("dependency", "rust-alloc" if x["demangled"].startswith("<alloc::") else "rust-core")
        recs.append({"component": comp, "dependency": dep, "stand_in_callees": stand, "id": PREFIX + "%x" % va, "start": va, "end": va + len(body), "body": x["symbol"], "demangled": x["demangled"], "label": sel[va]["label"],
                     "source_offset": b["offset"], "source_body_sha256": b["body_sha256"], "target_body_sha256": sha(tgt),
                     "comparison": res, "relocations": x["relocations"], "relocation_destinations": dests})
    return blob, list(bodies.values()), recs, rejected


if __name__ == "__main__":
    blob, bodies, recs, rejected = main(sys.argv[1])
    (HERE / "bodies.bin").write_bytes(bytes(blob))
    (HERE / "bodies.json").write_text(json.dumps({"bodies": bodies}, indent=1) + "\n")
    doc = {"schema_version": 1, "work_item": REL, "target": "node115", "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
           "summary": {"windows": len(recs), "bytes": sum(r["end"] - r["start"] for r in recs), "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in recs)},
           "records": recs, "rejected": rejected, "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(doc, indent=1) + "\n")
    sel_kind = {int(k, 16): v["source_kind"] for k, v in json.load(open(HERE / "select.json"), object_pairs_hook=_strict_object_pairs_263_2304).items() if "source_kind" in v}
    win = []
    for i, r in enumerate(recs):
        w = {"id": r["id"], "label": r["label"] + " (0x%x)" % r["start"], "component": r["component"]}
        if r["dependency"]: w["dependency"] = r["dependency"]
        win.append({**w, "target": "node115",
                    "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                    "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"], "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
                    "source_kind": sel_kind.get(r["start"], "rustc 1.95.0 compiler object (layout-equivalent stand-in types)"),
                    "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with a compiled body",
                    "evidence": REL + "/windows.json", "relocations": {"path": REL + "/windows.json", "pointer": ["records", i, "relocations"]}})
        if not r["dependency"] and r["start"] not in sel_kind: win[-1]["source_kind"] = "first-party clean-room rebuild, rustc 1.95.0 compiler object"
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": win}, separators=(",", ":")) + "\n")
    print("windows", len(recs), "bytes", doc["summary"]["bytes"], "raw-equal", doc["summary"]["raw_equal_bytes"], "bodies", len(bodies), "rejected", len(rejected))
    for x in rejected: print("rejected", x["start"], x["why"])
    reg = ROOT / "research/byte-windows.json"; r = json.loads(reg.read_text(), object_pairs_hook=_strict_object_pairs_263_2304)
    if SHARD not in r["shards"]: r["shards"].append(SHARD)
    for f in ("windows.json", "bodies.bin"): r["evidence_sha256"][REL + "/" + f] = sha((HERE / f).read_bytes())
    reg.write_text(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + chr(10))
