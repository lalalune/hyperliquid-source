"""Match the build.sh objects against node 115 0x2abe9d0, check the vtable that refers to it, and write bodies.bin,
windows.json, the shard and the evidence pins.   pack.py OUT_DIR   (run from the repository root after build.sh OUT_DIR)"""
import glob, hashlib, json, struct, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "research/work-items/RE-002-i3929-rust-core-drop-layouts/tools")); sys.path.insert(0, str(ROOT / "tools"))
import relmatch
from relnode import Node
from byte_progress import compare, load_registry
from elf_index import sections

PREFIX = "node115-p01hconntask-"; REL = HERE.relative_to(ROOT).as_posix(); SHARD = "research/byte-windows/rust-core-p01-hyper-conn-task-drop.json"
VA = 0x2abe9d0; VTABLE = 0x64491a0; POLL = 0x2b73060; PROTO_DROP = 0x2aa35a0
SYM = "drop_in_place$LT$futures_util..future..future..Map$LT$futures_util..future..try_future..MapErr$LT$hyper..client..conn..Connection"
LABEL = ("core::ptr::drop_in_place::<futures_util Map<MapErr<hyper 0.14 client::conn::Connection<MaybeHttpsStream<TcpStream>, Body>, "
         "Client::connect_to closure>, closure>> drop glue: tag <= 2 tail-calls the ProtoClient drop 0x2aa35a0; drop slot of the "
         "504-byte dyn Future vtable 0x64491a0 whose poll is the outer Map::poll 0x2b73060")
sha = lambda b: hashlib.sha256(b).hexdigest()


def vtable(data):
    """(drop, size, align, poll) of the vtable, read through .rela.dyn R_X86_64_RELATIVE entries."""
    secs = {s["name"]: s for s in sections(data)}
    r = secs[".rela.dyn"]; rel = {}
    for j in range(r["offset"], r["offset"] + r["size"], 24):
        o, info, a = struct.unpack_from("<QQq", data, j)
        if info == 8:
            rel[o] = a
    d = secs[".data.rel.ro"]; raw = lambda va: struct.unpack_from("<Q", data, d["offset"] + va - d["address"])[0]
    refs = sorted(o for o, a in rel.items() if a == VA)
    return dict(referrers=refs, drop=rel.get(VTABLE), size=raw(VTABLE + 8), align=raw(VTABLE + 16), poll=rel.get(VTABLE + 24))


def main(out):
    objs = sorted(glob.glob(out + "/cgu16/p13app-*.rcgu.o"))
    assert objs, "no objects"
    best = relmatch.run(objs, every=True, own=PREFIX, log=lambda *a: None)
    node = Node(); data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    reg = load_registry(ROOT)
    taken = [w for w in reg["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    assert not any(w["start"] < node.fde[VA] and VA < w["end"] for w in taken), "already registered"
    ids = {w["start"]: w["id"] for w in taken}
    assert PROTO_DROP in ids and POLL in ids
    hits = [x for x in best.get(VA, []) if SYM in x["symbol"]]
    others = [x for x in best.get(VA, []) if SYM not in x["symbol"]]
    print("candidates at %x: %d with the Map drop symbol, %d other bodies" % (VA, len(hits), len(others)))
    x = hits[0]; body = bytes.fromhex(x["body"]); tgt = node.at(VA, len(body))
    res = compare(body, tgt, x["relocations"]); assert res["relocation_qualified"]
    print("match %x %d B raw_equal %d relocation fields %d equal %d differs %d unverified %d" % (
        VA, len(body), res["raw_equal_bytes"], len(x["relocations"]), x["equal"], x["differs"], x["unverified"]))
    for r in x["resolution"]:
        print("  field", json.dumps(r, sort_keys=True)[:300])
    vt = vtable(data)
    print("vtable", {k: (hex(v) if isinstance(v, int) else [hex(i) for i in v]) for k, v in vt.items()})
    print("registered callee", hex(PROTO_DROP), ids[PROTO_DROP], "registered poll", hex(POLL), ids[POLL])
    assert vt == dict(referrers=[VTABLE], drop=VA, size=504, align=8, poll=POLL)
    rec = {"id": PREFIX + "%x" % VA, "start": VA, "end": VA + len(body), "symbol": x["symbol"], "demangled": x["demangled"],
           "source_offset": 0, "source_body_sha256": sha(body), "target_body_sha256": sha(tgt), "comparison": res,
           "relocations": x["relocations"], "resolution": x["resolution"], "vtable": dict(vt, address=VTABLE),
           "registered_neighbours": {"callee": ids[PROTO_DROP], "poll": ids[POLL]}}
    return body, rec


if __name__ == "__main__":
    body, rec = main(sys.argv[1])
    (HERE / "bodies.bin").write_bytes(body)
    doc = {"schema_version": 1, "work_item": REL, "target": "node115",
           "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
           "records": [rec], "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    win = [{"id": rec["id"], "label": LABEL, "component": "foundation", "dependency": "vendored-crates", "target": "node115",
            "start": rec["start"], "end": rec["end"], "target_body_sha256": rec["target_body_sha256"],
            "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": 0, "length": rec["end"] - rec["start"],
                       "body_sha256": rec["source_body_sha256"]},
            "source_kind": "rustc 1.95.0 post-ThinLTO compiler object (RE-002-node115-part-vendored-crates-13-hyper-conn-map harness, codegen-units 16)",
            "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with a compiled body; the relocation field resolves equal",
            "evidence": REL + "/windows.json", "relocations": {"path": REL + "/windows.json", "pointer": ["records", 0, "relocations"]}}]
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": win}, indent=1, sort_keys=True) + "\n")
    reg = ROOT / "research/byte-windows.json"; d = json.loads(reg.read_text())
    if SHARD not in d["shards"]: d["shards"].append(SHARD)
    for n in ("windows.json", "bodies.bin"): d["evidence_sha256"][REL + "/" + n] = sha((HERE / n).read_bytes())
    reg.write_text(json.dumps(d, separators=(",", ":"), sort_keys=True) + "\n")
