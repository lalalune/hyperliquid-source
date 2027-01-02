"""Match the build.sh objects against node 115 and write bodies.bin, bodies.json, windows.json and the shard.
pack.py OBJDIR SELECT.json   (run from the repository root; SELECT.json maps each target start to register to the representative of its shape in generator/fold.txt)"""
import collections, glob, hashlib, json, re, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE / "tools")); sys.path.insert(0, str(ROOT / "tools"))
import relmatch
from relnode import Node
from byte_progress import compare, load_registry

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



PREFIX = "node115-p03drop-"; REL = str(HERE.relative_to(ROOT)); SHARD = "research/byte-windows/dep-rust-core-p03-drops.json"
sha = lambda b: hashlib.sha256(b).hexdigest()

def fold_lines():
    out = {}
    for l in open(HERE / "generator/fold.txt"):
        f = l.split(None, 3); out[int(f[0], 16)] = f[3].strip() if len(f) > 3 else ""
    return out

def role(sym, dem):
    if "_rjem_" in sym: return sym
    if "dying_next" in dem: return "IntoIter::dying_next"
    if "opaque" in sym: return "unidentified callee (Stub)"
    return re.sub(r"drops::t[0-9a-f]+_[RC][0-9]::", "", dem)[:160]

def label(dem, fold):
    st = re.sub(r"drops::t([0-9a-f]+)_([RC][0-9])::", r"stand-in ", dem)
    if "drops::Call<T> as core::ops::drop::Drop" in dem:
        head = "core (rustc 1.95.0) out-of-line drop_in_place::<T> body, T not identified [reproduced as <Call<T> as Drop>::drop, an inline(never) wrapper over drop_in_place::<T>"
    elif dem.startswith("core::ptr::drop_in_place<drops::"):
        head = "core (rustc 1.95.0) drop_in_place::<T>, owner type T not identified [layout-equivalent stand-in struct reconstructed from the drop sequence"
    else:
        head = "%s (rustc 1.95.0) %s [real type arguments not identified; layout-equivalent stand-ins" % ("alloc" if dem.startswith("<alloc::") else "core", re.sub(r"<drops::[^<>]*>", "<..>", dem)[:120])
    return head + "; drop sequence %s; callee bodies (dying_next, nested drops) checked only to start complete FDEs]" % fold[:200]

def main(objdir, select):
    sel = {int(k, 16): v for k, v in json.load(open(select), object_pairs_hook=_strict_object_pairs_264_2334).items()}; keep = set(sel)
    best = relmatch.run(sorted(glob.glob(objdir + "/*.o")), every=True, own=PREFIX, log=lambda *a: None)
    node = Node(); folds = fold_lines()
    import sqlite3
    taken = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    blob = bytearray(); bodies = {}; recs = []; rejected = []
    for va in sorted(keep):
        if any(w["start"] < va + 1 and va < w["end"] for w in taken): rejected.append({"start": hex(va), "why": "already registered by another packet"}); continue
        h = [x for x in best.get(va, []) if x["end"] - x["start"] >= 16]
        if not h: rejected.append({"start": hex(va), "why": "no relocation-qualified body"}); continue
        x = h[0]; body = bytes.fromhex(x["body"]); tgt = node.at(va, len(body))
        res = compare(body, tgt, x["relocations"])
        if not res["relocation_qualified"]: rejected.append({"start": hex(va), "why": "compare failed"}); continue
        bysym = collections.defaultdict(set)
        for r in x["resolution"]: bysym[r["symbol"] or r["detail"]].add(r["field_target"])
        if any(len(v) > 1 for v in bysym.values()): rejected.append({"start": hex(va), "why": "one symbol, two destinations"}); continue
        if x["symbol"] not in bodies:
            bodies[x["symbol"]] = {"symbol": x["symbol"], "demangled": x["demangled"], "object": x["object"], "offset": len(blob), "length": len(body), "body_sha256": sha(body)}
            blob += body
        b = bodies[x["symbol"]]
        dests = [{"offset": r["offset"], "role": role(r["symbol"], r["detail"] if "callee" in r["detail"] else r["symbol"]), "field_target": hex(r["field_target"]),
                  "fde_start": r["field_target"] in node.fde, "relmatch": r["outcome"]} for r in x["resolution"]]
        recs.append({"id": PREFIX + "%x" % va, "start": va, "end": va + len(body), "body": x["symbol"], "demangled": x["demangled"],
                     "source_offset": b["offset"], "source_body_sha256": b["body_sha256"], "target_body_sha256": sha(tgt),
                     "shape_representative": sel[va], "drop_sequence": folds.get(int(sel[va], 16), "") if sel[va] else "", "comparison": res, "relocations": x["relocations"], "relocation_destinations": dests})
    return blob, list(bodies.values()), recs, rejected

if __name__ == "__main__":
    blob, bodies, recs, rejected = main(sys.argv[1], sys.argv[2])
    (HERE / "bodies.bin").write_bytes(bytes(blob))
    (HERE / "bodies.json").write_text(json.dumps({"bodies": bodies}, indent=1) + "\n")
    doc = {"schema_version": 1, "work_item": REL, "target": "node115", "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
           "summary": {"windows": len(recs), "bytes": sum(r["end"] - r["start"] for r in recs), "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in recs)},
           "records": recs, "rejected": rejected, "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(doc, indent=1) + "\n")
    folds = fold_lines(); win = []
    for i, r in enumerate(recs):
        win.append({"id": r["id"], "label": label(r["demangled"], r["drop_sequence"]), "component": "foundation", "dependency": "rust-alloc" if r["demangled"].startswith("<alloc::") else "rust-core", "target": "node115",
                    "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                    "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"], "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
                    "source_kind": "rustc 1.95.0 compiler object (layout-equivalent stand-in types)",
                    "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with a compiled body",
                    "evidence": REL + "/windows.json", "relocations": {"path": REL + "/windows.json", "pointer": ["records", i, "relocations"]}})
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": win}, separators=(",", ":")) + "\n")
    print("windows", len(recs), "bytes", doc["summary"]["bytes"], "raw-equal", doc["summary"]["raw_equal_bytes"], "bodies", len(bodies), "rejected", len(rejected))
    reg = ROOT / "research/byte-windows.json"; r = json.loads(reg.read_text(), object_pairs_hook=_strict_object_pairs_264_2334)
    if SHARD not in r["shards"]: r["shards"].append(SHARD)
    for f in ("windows.json", "bodies.bin"): r["evidence_sha256"][REL + "/" + f] = sha((HERE / f).read_bytes())
    reg.write_text(json.dumps(r, separators=(",", ":")) + chr(10))
