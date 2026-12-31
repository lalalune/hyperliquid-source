import hashlib
import json

D = "research/work-items/RE-009-node115-abci-third-writer-field-copies"
P = "research/byte-windows/fp-abci.json"
d = json.load(open(P))
W = d["windows"]
recs = json.load(open(D + "/compiled.json"))["records"]
W[:] = [x for x in W if not x["id"].startswith("node115-fp-abci-third-writer-copy-")]
for i, r in enumerate(recs):
    src = dict(r["source"])
    src["length"] = r["end"] - r["start"]
    w = dict(id="node115-fp-abci-third-writer-copy-%x" % r["start"], component="abci", target="node115", start=r["start"], end=r["end"],
             label="ABCI rmp_serde serialize_field, key %s, third Exchange-writer copy of %s (twin source reused; key, callees and caller chain bound)" % (r["key"], r["twin_start"]),
             source_kind="first-party clean-room rebuild", target_body_sha256=r["target_body_sha256"],
             boundary_basis="Full node #115 .text FDE body; source is the committed build body of registered twin %s" % r["twin"],
             evidence=D + "/compiled.json", source=src,
             relocations=dict(path=D + "/compiled.json", pointer=["records", i, "relocations"]))
    assert not [x for x in W if x["target"] == "node115" and x["start"] < w["end"] and x["end"] > w["start"]], w["id"]
    W.append(w)
W.sort(key=lambda x: x["start"])
raw = open(P).read()
open(P, "w").write(json.dumps(d, indent=1, ensure_ascii=False, sort_keys=True) + "\n" if raw.startswith("{\n") else json.dumps(d, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
M = "research/byte-windows.json"
m = json.load(open(M))
m["evidence_sha256"][D + "/compiled.json"] = hashlib.sha256(open(D + "/compiled.json", "rb").read()).hexdigest()
open(M, "w").write(json.dumps(m, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
print("ok", len(recs), "windows", sum(r["end"] - r["start"] for r in recs), "B")
