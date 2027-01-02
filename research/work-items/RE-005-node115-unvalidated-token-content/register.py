"""Register the two Unvalidated<Token> Content-serializer windows from records.json in fp-action-wire.json and pin evidence digests."""
import hashlib, json

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


D = "research/work-items/RE-005-node115-unvalidated-token-content"
P = "research/byte-windows/fp-action-wire.json"
d = json.load(open(P), object_pairs_hook=_strict_object_pairs_265_0004); W = d["windows"]
recs = json.load(open(D + "/records.json"), object_pairs_hook=_strict_object_pairs_265_0004)["records"]
for i, r in enumerate(recs):
    w = dict(id="node115-aw-unvalidated-token-content-%x" % r["start"],
             label="<Unvalidated<Token> as Serialize>::serialize::<serde ContentSerializer<E>> (Content::U64 -> NewtypeStruct Token -> NewtypeStruct Unvalidated; value by reference) (0x%x)" % r["start"],
             component="action-wire", target="node115", start=r["start"], end=r["end"],
             target_body_sha256=r["target_body_sha256"],
             source=dict(path=D + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"], body_sha256=r["source_body_sha256"]),
             source_kind="first-party clean-room stand-in (MIT): derived Serialize for Unvalidated<T>/Token instantiated with serde 1.0.229 ContentSerializer, rustc 1.95.0, ThinLTO, opt-level 3, overflow checks, 2 CGUs, tikv-jemallocator 0.6.0",
             boundary_basis="Complete node 115 .text FDE, equal rustc symbol extent, CFI rows and 40-byte LSDA; all 11 relocation destinations checked in records.json (Token/Unvalidated string constants, malloc/handle_alloc_error/panic_in_cleanup GOT slots, drop_in_place<Content> body-equal, _Unwind_Resume PLT JUMP_SLOT)",
             evidence=D + "/records.json",
             relocations=dict(path=D + "/records.json", pointer=["records", i, "relocations"]))
    W[:] = [x for x in W if x["id"] != w["id"]]
    W.append(w)
W.sort(key=lambda x: x["start"])
raw = open(P).read()
NL = chr(10)
open(P, "w").write(json.dumps(d, indent=1, ensure_ascii=False) + NL if raw.startswith("{" + NL) else json.dumps(d, separators=(",", ":"), ensure_ascii=False) + NL)
M = "research/byte-windows.json"; m = json.load(open(M), object_pairs_hook=_strict_object_pairs_265_0004)
h = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
for f in ("bodies.bin", "records.json"):
    m["evidence_sha256"][D + "/" + f] = h(D + "/" + f)
open(M, "w").write(json.dumps(m, separators=(",", ":"), ensure_ascii=False) + NL)
print("ok", len(W))
