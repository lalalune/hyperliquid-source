import hashlib
import json

def _strict_object_pairs_266_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



D = "research/work-items/RE-009-node115-l1-create-vault-tuple-writer"
P = "research/byte-windows/l1-shared-create-vault-tuple-writer.json"
M = "research/byte-windows.json"
recs = json.load(open(D + "/records.json"), object_pairs_hook=_strict_object_pairs_266_0034)["records"]
W = []
for i, r in enumerate(recs):
    W.append(dict(
        id="node115-l1-create-vault-tuple-writer-%x" % r["start"], component="l1-shared", dependency="vendored-crates",
        target="node115", start=r["start"], end=r["end"],
        label="rmp_serde::encode::write_named::<Vec<u8>, (Address, CreateVaultAction)> for the vault address hash (0x%x)" % r["start"],
        source_kind="rustc 1.95.0 ThinLTO per-unit object of a committed Rust probe",
        target_body_sha256=r["target_body_sha256"],
        boundary_basis="Complete .eh_frame .text FDE and whole rustc STT_FUNC, equal in length and in all bytes outside relocation fields",
        evidence=D + "/records.json",
        source=dict(path=D + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["source_length"],
                    body_sha256=r["source_body_sha256"]),
        relocations=dict(path=D + "/records.json", pointer=["records", i, "relocations"])))
open(P, "w").write(json.dumps(dict(schema_version=1, windows=W), separators=(",", ":"), ensure_ascii=False) + "\n")
m = json.load(open(M), object_pairs_hook=_strict_object_pairs_266_0034)
if P not in m["shards"]:
    ordered = m["shards"] == sorted(m["shards"])
    m["shards"].append(P)
    if ordered:
        m["shards"].sort()
h = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
for f in ("bodies.bin", "records.json"):
    m["evidence_sha256"][D + "/" + f] = h(D + "/" + f)
open(M, "w").write(json.dumps(m, separators=(",", ":"), ensure_ascii=False) + "\n")
print("ok", len(W))
