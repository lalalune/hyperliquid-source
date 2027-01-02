import json, hashlib

def _strict_object_pairs_266_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


D = "research/work-items/RE-009-node115-abci-rmp-module-enum-serialize-fields"
P = "research/byte-windows/fp-abci.json"
d = json.load(open(P), object_pairs_hook=_strict_object_pairs_266_0034); W = d["windows"]
recs = json.load(open(D + "/compiled.json"), object_pairs_hook=_strict_object_pairs_266_0034)["records"]
for i, r in enumerate(recs):
    w = dict(id="node115-fp-abci-rmp-module-enum-serialize-field-%x" % r["start"], component="abci", target="node115", start=r["start"], end=r["end"],
             label=("ABCI rmp_serde SerializeStruct::serialize_field, key hcm, HcmMode unit enum (own-module form) 0x%x" if "hcm" in r["role"] else "ABCI rmp_serde SerializeStruct::serialize_field, key chn, Chain unit enum Local / Sandbox / Testnet / Mainnet via jump table 0x%x") % r["start"],
             source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
             boundary_basis="Full node #115 .text FDE body and whole rustc 1.95.0 STT_FUNC rmp_serde Compound serialize_field::<unit enum>",
             evidence=D + "/compiled.json",
             source=dict(path=D + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["source_length"], body_sha256=r["source_body_sha256"]),
             relocations=dict(path=D + "/compiled.json", pointer=["records", i, "relocations"]))
    W[:] = [x for x in W if x["id"] != w["id"]]
    assert not [x for x in W if x["start"] < w["end"] and x["end"] > w["start"]]
    W.append(w)
W.sort(key=lambda x: x["start"])
raw = open(P).read()
open(P, "w").write(json.dumps(d, indent=1, ensure_ascii=False) + "\n" if raw.startswith("{\n") else json.dumps(d, separators=(",", ":"), ensure_ascii=False) + "\n")
M = "research/byte-windows.json"; m = json.load(open(M), object_pairs_hook=_strict_object_pairs_266_0034)
h = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
for f in ("bodies.bin", "compiled.json"):
    m["evidence_sha256"][D + "/" + f] = h(D + "/" + f)
open(M, "w").write(json.dumps(m, separators=(",", ":"), ensure_ascii=False) + "\n")
print("ok", len(W))
