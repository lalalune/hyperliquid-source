"""Match the build.sh objects against node 115 and write bodies.bin, windows.json, the shard and the evidence pins.
pack.py OBJDIR   (run from the repository root after build.sh OBJDIR)

One relocation field may differ: the call of k256 AffinePoint::to_encoded_point. The node's callee (0x2f33ed0, 478 B) is
registered by RE-002-node115-k256-link; this probe compiles that callee at 400 B. The field names the same function by
symbol; the compiled callee bodies differ."""
import glob, hashlib, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parents[2]
TOOLS = ROOT / "research/work-items/RE-002-i3929-rust-core-drop-layouts/tools"
sys.path.insert(0, str(TOOLS)); sys.path.insert(0, str(ROOT / "tools"))
import relmatch
from relnode import Node
from byte_progress import compare, load_registry

PREFIX = "node115-p01ethpk-"; REL = HERE.relative_to(ROOT).as_posix(); SHARD = "research/byte-windows/rust-core-p01-ethers-pubkey-address.json"
SYM = "_ZN11ethers_core5utils21public_key_to_address"
VA = 0x16a22e0
CALLEE = "ToEncodedPoint$LT$k256..Secp256k1$GT$$GT$16to_encoded_point"
LABEL = ("ethers-core 2.0.14 utils::public_key_to_address (k256 VerifyingKey -> Address: to_encoded_point(false), assert 64-byte "
         "raw key at z_vendor/ethers-core/src/utils/mod.rs:406:5, tiny-keccak Keccak::v256 update/finalize, last 20 bytes). Body equal "
         "outside relocations; 11 of 12 fields resolve equal, the to_encoded_point callee (0x2f33ed0) compiles to a different body in "
         "this probe. Six GOT call sites (0x15885c2, 0x2a45bca, 0x2a45ec6, 0x2aeb830, 0x2cb6e50, 0x564a4fa)")
sha = lambda b: hashlib.sha256(b).hexdigest()

def main(objdir):
    objs = sorted(glob.glob(objdir + "/release/deps/hl_pk_probe-*.o"))
    best = relmatch.run(objs, every=True, own=PREFIX, log=print)
    node = Node()
    taken = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
    assert not any(w["start"] < node.fde[VA] and VA < w["end"] for w in taken), "already registered"
    h = [x for x in best.get(VA, []) if x["symbol"].startswith(SYM) and not x["unverified"]]
    assert len(h) == 1, "no single compiled public_key_to_address"
    x = h[0]; body = bytes.fromhex(x["body"]); tgt = node.at(VA, len(body))
    assert len(body) == node.fde[VA] - VA, "complete FDE"
    res = compare(body, tgt, x["relocations"]); assert res["relocation_qualified"]
    bad = [r for r in x["resolution"] if r["outcome"] != "equal"]
    assert len(bad) == 1 and CALLEE in bad[0]["symbol"], bad
    rec = {"id": PREFIX + "%x" % VA, "start": VA, "end": VA + len(body), "symbol": x["symbol"], "demangled": x["demangled"],
           "source_offset": 0, "source_body_sha256": sha(body), "target_body_sha256": sha(tgt), "comparison": res,
           "relocations": x["relocations"], "resolution": x["resolution"], "differing_fields": [r["detail"] for r in bad]}
    print("match %x %d B raw_equal %d relocation fields %d equal %d differs %d unverified %d" % (VA, len(body), res["raw_equal_bytes"], len(x["relocations"]), x["equal"], x["differs"], x["unverified"]))
    for r in bad: print("differing field:", r["detail"][:160])
    return body, rec

if __name__ == "__main__":
    body, rec = main(sys.argv[1])
    (HERE / "bodies.bin").write_bytes(body)
    doc = {"schema_version": 1, "work_item": REL, "target": "node115", "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
           "records": [rec], "captured_binary_executed": False}
    (HERE / "windows.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    win = [{"id": rec["id"], "label": LABEL, "component": "foundation", "dependency": "vendored-crates", "target": "node115", "start": rec["start"], "end": rec["end"], "target_body_sha256": rec["target_body_sha256"],
            "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": 0, "length": rec["end"] - rec["start"], "body_sha256": rec["source_body_sha256"]},
            "source_kind": "rustc 1.95.0 post-ThinLTO compiler object (ethers-core 2.0.14 probe, z_vendor path remap)",
            "boundary_basis": "Complete .eh_frame .text FDE; full body compares relocation-qualified with a compiled body; 11 of 12 relocation fields resolve equal, one callee compiles differently",
            "evidence": REL + "/windows.json", "relocations": {"path": REL + "/windows.json", "pointer": ["records", 0, "relocations"]}}]
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": win}, indent=1, sort_keys=True) + "\n")
    reg = ROOT / "research/byte-windows.json"; d = json.loads(reg.read_text())
    if SHARD not in d["shards"]: d["shards"].append(SHARD)
    for n in ("windows.json", "bodies.bin"): d["evidence_sha256"][REL + "/" + n] = sha((HERE / n).read_bytes())
    reg.write_text(json.dumps(d, separators=(",", ":"), sort_keys=True) + "\n")
