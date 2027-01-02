"""Register the 0x506b0f0 window from records.json in the vendored-crates shard and pin evidence digests."""
import hashlib, json

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


D = "research/work-items/RE-005-node115-pretty-newtype-entry"
P = "research/byte-windows/dep-vendored-crates-06.json"
d = json.load(open(P), object_pairs_hook=_strict_object_pairs_265_0004); W = d["windows"]
recs = json.load(open(D + "/records.json"), object_pairs_hook=_strict_object_pairs_265_0004)["records"]
VALUE = {0x506b0f0: "derived u64 newtype", 0x5086250: "transparent u32 newtype (or Cell/AtomicU32: same bytes)"}
for i, r in enumerate(recs):
    w = dict(id="node115-aw-pretty-newtype-entry-%x" % r["start"],
             label="serde_core (1.0.229) SerializeMap::serialize_entry::<str, %s> on serde_json Compound<&mut Vec<u8>, PrettyFormatter> (callers include action-wire pretty serializers) (0x%x)" % (VALUE[r["start"]], r["start"]),
             component="foundation", dependency="vendored-crates", target="node115", start=r["start"], end=r["end"],
             target_body_sha256=r["target_body_sha256"],
             source=dict(path=D + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"], body_sha256=r["source_body_sha256"]),
             source_kind="serde 1.0.229 + serde_json 1.0.154 + itoa 1.0.11 generic code instantiated by a first-party MIT stand-in crate, rustc 1.95.0, ThinLTO, opt-level 3, overflow checks, 2 CGUs, tikv-jemallocator 0.6.0",
             boundary_basis="Complete node 115 .text FDE, equal rustc symbol extent and CFI rows, no LSDA in either; relocation destinations listed in records.json (itoa write callee body-equal, string, Location and GOT slots checked; serialize_key and do_reserve_and_handle destinations not body-proven)",
             evidence=D + "/records.json",
             relocations=dict(path=D + "/records.json", pointer=["records", i, "relocations"]))
    W[:] = [x for x in W if x["id"] != w["id"]]
    W.append(w)
W.sort(key=lambda x: x["start"])
raw = open(P).read()
open(P, "w").write(json.dumps(d, indent=1, ensure_ascii=False) + "\n" if raw.startswith("{\n") else json.dumps(d, separators=(",", ":"), ensure_ascii=False) + "\n")
M = "research/byte-windows.json"; m = json.load(open(M), object_pairs_hook=_strict_object_pairs_265_0004)
h = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
for f in ("bodies.bin", "records.json"):
    m["evidence_sha256"][D + "/" + f] = h(D + "/" + f)
open(M, "w").write(json.dumps(m, separators=(",", ":"), ensure_ascii=False) + "\n")
print("ok", len(W))
