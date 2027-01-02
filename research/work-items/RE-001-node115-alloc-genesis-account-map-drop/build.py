"""RE-001 node 115: <BTreeMap<[u8; 20], Account> as Drop>::drop at 0x5bd3290 (rust-alloc generic, genesis account layout).

Compiles the act.rs stand-in of RE-001-node115-genesis-account-cleanup with that packet's own recipe (its rebuild.py
compile_objects: rustc 1.95.0 -O, overflow checks, 16 codegen units, rlib, bytes 1.11.1 and tikv-jemallocator 0.6.0 from
the locked Genesis manifest), takes the one 278-byte BTreeMap Drop body and compares it relocation-qualified with the
complete .text FDE at 0x5bd3290.
--match writes windows.json and bodies.bin; --register also writes the shard and pins the evidence.
Static only: the captured node binary is read, never executed.
"""
import csv, hashlib, importlib.util, json, os, struct, sys
from pathlib import Path
sys.path.insert(0, "tools")
from byte_progress import compare, load_registry

HERE = Path("research/work-items/RE-001-node115-alloc-genesis-account-map-drop")
GEN = "research/work-items/RE-001-node115-genesis-account-cleanup/rebuild.py"
BASE = "research/work-items/RE-001-node115-foundation-vecdeque-insert-variants/build.py"
SHARD = "research/byte-windows/rust-alloc-genesis-account-map-drop.json"
START, END = 0x5BD3290, 0x5BD33A6
ID = "node115-alloc-genesis-account-map-drop-5bd3290"
LABEL = ("alloc (rustc 1.95.0) <BTreeMap<K, V> as Drop>::drop, K 20 bytes, V 152 bytes (Option<u64>, [u64; 4], Option<Bytes> at +80, "
         "Option<BTreeMap<[u8; 32], [u8; 32]>> at +16, Option<[u8; 32]>), the genesis account map [layout-equivalent stand-in "
         "act.rs of RE-001-node115-genesis-account-cleanup; the node type names are not established]; calls dying_next 0x5bd1b30, "
         "the inner map drop 0x5bd2ab0 and the IntoIter DropGuard 0x5bd16e0 (all registered)")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    argv, sys.argv = sys.argv, sys.argv[:1]
    spec.loader.exec_module(mod)
    sys.argv = argv
    return mod


def main(register):
    gen, base = load("genesis_rebuild", GEN), load("vdinsert_base", BASE)
    data = Path(base.ELF).read_bytes()
    if not (hashlib.sha256(data).hexdigest() == base.SHA):
        raise AssertionError()
    img = base.Image(data)
    fdes = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(open("work/index/node-115-fde.tsv"), delimiter=chr(9))
            if r["section"] == ".text"}
    if not (fdes[START] == END):
        raise AssertionError()
    out = Path(os.environ.get("TMPDIR", "work")).resolve() / "alloc-genesis-account-map-drop"
    syms = gen.compile_objects(out)
    target = img.rd(START, END - START)
    hits = sorted(n for n, (b, f, l) in syms.items() if "Drop$GT$4drop" in n and len(b) == END - START)
    print("278-byte Drop bodies", len(hits))
    if not (len(hits) == 1):
        raise AssertionError(hits)
    name = hits[0]
    body, fields, lsda = syms[name]
    res = compare(body, target, fields)
    print("symbol", name)
    print("comparison", json.dumps({k: res[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes",
                                                       "equal_non_relocation_bytes", "relocation_qualified")}))
    if not (res["relocation_qualified"]):
        raise AssertionError()
    dests = []
    for r in fields:
        v, = struct.unpack_from("<i", target, r["offset"])
        d = START + r["offset"] + v - r["addend"]
        e = {"offset": r["offset"], "kind": r["kind"], "symbol": r["symbol"]}
        if r["kind"] == 9:
            e["got_slot"] = hex(d)
            d = img.relative.get(d)
        e["va"] = None if d is None else hex(d)
        dests.append(e)
        print("relocation", r["offset"], r["kind"], r["symbol"][-60:], e["va"])
    rec = {"id": ID, "start": START, "end": END, "body": name, "source_offset": 0,
           "source_body_sha256": hashlib.sha256(body).hexdigest(), "target_body_sha256": hashlib.sha256(target).hexdigest(),
           "comparison": {k: res[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes",
                                              "equal_non_relocation_bytes", "raw_equal", "relocation_qualified")},
           "relocations": [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in fields],
           "relocation_destinations": dests}
    (HERE / "bodies.bin").write_bytes(body)
    doc = {"schema_version": 1, "work_item": "RE-001", "target": base.ELF, "target_sha256": base.SHA,
           "recipe": "compile_objects of " + GEN, "records": [rec], "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(doc, indent=1) + chr(10))
    if register:
        reg = json.loads(Path("research/byte-windows.json").read_text())
        ev = str(HERE / "windows.json")
        w = {"id": ID, "label": LABEL, "component": "foundation", "dependency": "rust-alloc", "target": "node115",
             "start": START, "end": END, "target_body_sha256": rec["target_body_sha256"],
             "source": {"path": str(HERE / "bodies.bin"), "encoding": "binary", "offset": 0, "length": len(body),
                        "body_sha256": rec["source_body_sha256"]},
             "source_kind": "rustc 1.95.0 compiler object (layout-equivalent stand-in, rlib, 16 codegen units)",
             "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with the compiled body",
             "evidence": ev, "relocations": {"path": ev, "pointer": ["records", 0, "relocations"]}}
        Path(SHARD).write_text(json.dumps({"schema_version": 1, "windows": [w]}, separators=(",", ":"), ensure_ascii=False) + chr(10))
        if SHARD not in reg["shards"]:
            reg["shards"].append(SHARD)
        reg["evidence_sha256"][ev] = hashlib.sha256((HERE / "windows.json").read_bytes()).hexdigest()
        reg["evidence_sha256"][str(HERE / "bodies.bin")] = hashlib.sha256(body).hexdigest()
        Path("research/byte-windows.json").write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + chr(10))
        print("registered", ID)


if __name__ == "__main__":
    main("--register" in sys.argv)
