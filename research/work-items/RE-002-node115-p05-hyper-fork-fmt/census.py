#!/usr/bin/env python3
"""Record and check the windows of this packet against node 115.

census.py record DIR...   match every object below DIR against uncompared FDEs, write census.json, bodies.bin and the shard
census.py rebuild DIR...  match again from a separate build and require the recorded bodies and resolutions
census.py verify          recompare the committed bodies with the target
census.py self-test       verify, then require that corrupted records are rejected
"""
import copy, hashlib, json, re, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(HERE / "match"), str(ROOT / "tools")]
from byte_progress import compare
from elf_index import sections

NAME = HERE.relative_to(ROOT).as_posix()
PREFIX = "node115-p05-hfork"
SHARD = ROOT / "research/byte-windows/dep-rust-core-p05-hyper-fork-fmt.json"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WANTED = {
    0x2e8b3f0: ('hyper-fork (hyper 0.14.16 with the node patch) <&hyper::proto::h1::decode::Decoder as core::fmt::Debug>::fmt: Decoder::fmt and the derived <decode::Kind as Debug>::fmt (Length / Chunked / Eof) inlined, called from <conn::Reading as Debug>::fmt', "foundation", "vendored-crates"),
    0x2c947e0: ('core (rustc-1.95.0-sysroot) drop_in_place of one of two layout-identical types, Result<Result<http::Response<hyper::Body>, (hyper::Error, Option<http::Request<hyper::Body>>)>, tokio::sync::oneshot::error::RecvError> or UnsafeCell<Option<Result<http::Response<hyper::Body>, (hyper::Error, Option<http::Request<hyper::Body>>)>>> (hyper-fork client dispatch oneshot)', "foundation", "rust-core"),
    0x2c948f0: ('core (rustc-1.95.0-sysroot) drop_in_place of one of two layout-identical types, Result<Result<http::Response<hyper::Body>, (hyper::Error, Option<http::Request<hyper::Body>>)>, tokio::sync::oneshot::error::RecvError> or UnsafeCell<Option<Result<http::Response<hyper::Body>, (hyper::Error, Option<http::Request<hyper::Body>>)>>> (hyper-fork client dispatch oneshot)', "foundation", "rust-core"),
}

def sha(b): return hashlib.sha256(b).hexdigest()

class Image:
    def __init__(self):
        self.d = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        assert sha(self.d) == TARGET
        self.t = next(s for s in sections(self.d) if s["name"] == ".text")
    def at(self, a, b):
        o = self.t["offset"] - self.t["address"]
        return self.d[o + a:o + b]

def matches(dirs, every):
    from relmatch import run
    return run(dirs, minb=20, every=every, own=PREFIX)

def clean(hit): return not hit["differs"] and not hit["unverified"]

def record(dirs):
    best = matches(dirs, False); rows = []; blob = b""; img = Image()
    for va, hits in sorted(best.items()):
        h = hits[0]
        if va not in WANTED: continue
        if not clean(h):
            print("left out", hex(va), h["end"] - va, "differs", h["differs"], "unverified", h["unverified"]); continue
        body = bytes.fromhex(h["body"])
        rows.append({"id": f"{PREFIX}-{va:x}", "start": va, "end": h["end"], "symbol": h["symbol"], "demangled": sorted({x["demangled"] for x in hits if clean(x)}),
            "source_offset": len(blob), "source_body_sha256": sha(body),
            "target_body_sha256": sha(img.at(va, h["end"])), "relocations": h["relocations"],
            "resolution": [{k: r[k] for k in ("offset", "detail", "field_target")} for r in h["resolution"]]})
        blob += body
    (HERE / "bodies.bin").write_bytes(blob)
    doc = {"target_sha256": TARGET, "bodies_sha256": sha(blob), "records": rows}
    doc["totals"] = check(doc, blob, img)
    (HERE / "census.json").write_text(json.dumps(doc, indent=1) + "\n")
    windows = [{"id": r["id"], "label": WANTED[r["start"]][0],
        "component": WANTED[r["start"]][1], "dependency": WANTED[r["start"]][2], "target": "node115", "start": r["start"], "end": r["end"],
        "target_body_sha256": r["target_body_sha256"],
        "source": {"path": NAME + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"],
                   "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
        "source_kind": "rustc 1.95.0 ThinLTO build of crates.io hyper 0.14.16 with the recovered node patch (hyper codegen-units 1), h2 0.3.26, tokio 1.53.1",
        "boundary_basis": "Complete node 115 .text FDE and complete post-ThinLTO compiler function", "evidence": NAME + "/census.json",
        "relocations": {"path": NAME + "/census.json", "pointer": ["records", i, "relocations"]}} for i, r in enumerate(rows)]
    SHARD.write_text(json.dumps({"schema_version": 1, "windows": windows}, separators=(",", ":")) + "\n")
    print("recorded", doc["totals"])

def check(doc, blob, img=None):
    img = img or Image(); raw = size = 0; last = 0; off = 0
    assert doc["target_sha256"] == TARGET and doc["bodies_sha256"] == sha(blob)
    for r in doc["records"]:
        n = r["end"] - r["start"]; source = blob[r["source_offset"]:r["source_offset"] + n]; target = img.at(r["start"], r["end"])
        assert r["source_offset"] == off and r["start"] >= last and len(source) == n
        assert sha(source) == r["source_body_sha256"] and sha(target) == r["target_body_sha256"]
        c = compare(source, target, r["relocations"])
        assert not c["non_relocation_difference_offsets"], hex(r["start"])
        fields = {x["offset"]: x for x in r["relocations"]}
        assert sorted(fields) == sorted(x["offset"] for x in r["resolution"])
        for x in r["resolution"]:
            p = x["offset"]; f = fields[p]
            assert r["start"] + p - f["addend"] + int.from_bytes(target[p:p + 4], "little", signed=True) == x["field_target"]
        raw += sum(a == b for a, b in zip(source, target)); size += n; last = r["end"]; off += n
    assert off == len(blob)
    return {"windows": len(doc["records"]), "bytes": size, "equal_bytes_before_relocation": raw,
            "relocations": sum(len(r["relocations"]) for r in doc["records"])}

def load():
    return json.loads((HERE / "census.json").read_text()), (HERE / "bodies.bin").read_bytes()

def verify(doc=None, blob=None):
    if doc is None: doc, blob = load()
    t = check(doc, blob); assert t == doc["totals"]
    return t

def rebuild(dirs):
    doc, blob = load(); best = matches(dirs, True); bad = 0
    for r in doc["records"]:
        body = blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]].hex()
        if not any(h["symbol"] == r["symbol"] and h["body"] == body and h["relocations"] == r["relocations"] and clean(h)
                   for h in best.get(r["start"], [])):
            bad += 1; print("not rebuilt", hex(r["start"]))
    assert not bad
    print("rebuilt", len(doc["records"]), "of", len(doc["records"]), "recorded bodies with the same relocations, all references equal")

def self_test(doc=None, blob=None):
    if doc is None: doc, blob = load()
    verify(doc, blob); caught = 0
    def flip(d, b): b[0] ^= 1; d["bodies_sha256"] = sha(bytes(b)); d["records"][0]["source_body_sha256"] = sha(bytes(b[:d["records"][0]["end"] - d["records"][0]["start"]]))
    def bound(d, b): d["records"][1]["end"] -= 1
    def reloc(d, b): next(r for r in d["records"] if r["relocations"])["relocations"].pop()
    def place(d, b): next(r for r in d["records"] if r["resolution"])["resolution"][0]["field_target"] += 16
    def swap(d, b): d["records"][0]["start"], d["records"][0]["end"] = d["records"][1]["start"], d["records"][1]["end"]
    for change in (flip, bound, reloc, place, swap):
        d, b = copy.deepcopy(doc), bytearray(blob); change(d, b)
        try: check(d, bytes(b))
        except (AssertionError, ValueError, KeyError): caught += 1
    assert caught == 5
    return caught

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if cmd == "record": record(sys.argv[2:])
    elif cmd == "rebuild": rebuild(sys.argv[2:])
    elif cmd == "self-test": print("self-test passed:", self_test(), "corrupted records rejected")
    else: print("verified", verify())
