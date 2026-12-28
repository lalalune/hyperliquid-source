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
PREFIX = "node115-p05-unamefold"
SHARD = ROOT / "research/byte-windows/dep-rust-core-p05-user-name-deque-fold.json"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WANTED = {
    0x4fcfc60: ("core (rustc 1.95.0) <core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::Iter<(User, Vec<u64>)>> as Iterator>::fold, the enumerate/for_each half of VecDeque::write_iter_wrapping (User = 20-byte Address stand-in, u64 = layout stand-in for an 8-byte Copy element; owning map not identified); called by VecDeque::clone 0x5851d00", "foundation", "rust-core"),
    0x4fd2870: ("core (rustc 1.95.0) <core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::Iter<(User, String)>> as Iterator>::fold, the enumerate/for_each half of VecDeque::write_iter_wrapping, for the small store of an L1Map<User, String> (User = 20-byte Address; inferred owner Exchange::user_to_display_name); called by VecDeque<(User, String)>::clone 0x5831c90", "foundation", "rust-core"),
    0x4fd8460: ("core (rustc 1.95.0) <core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::Iter<(K, Vec<E>)>> as Iterator>::try_fold, the Take half of VecDeque::write_iter_wrapping (K = 12-byte Copy key, E = 32-byte element with a non-Copy Clone; layout stand-ins K12 and N4, owning map not identified); called by the VecDeque clone 0x5836d20", "foundation", "rust-core"),
    0x4fd6d30: ("core (rustc 1.95.0) <core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::Iter<(u64, V)>> as Iterator>::try_fold, the Take half of VecDeque::write_iter_wrapping, for the small store of an L1Map<u64, V> (V = 72-byte value: an L1Map with 96-byte entries, then a Result<[u8; 32], ()>-like enum; layout stand-in V72 of RE-001-node115-alloc-l1map-set-clone-subtree, owning map not identified); calls clone_subtree 0x522afe0 and VecDeque clone 0x584e2e0; called by the VecDeque clone 0x583abf0", "foundation", "rust-core"),
    0x4fd8ae0: ("core (rustc 1.95.0) <core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::Iter<(u64, V)>> as Iterator>::try_fold, the Take half of VecDeque::write_iter_wrapping, for the small store of a second L1Map<u64, V> instance with the same 72-byte value layout (layout stand-in V72 of RE-001-node115-alloc-l1map-set-clone-subtree, owning map not identified); same code as 0x4fd6d30, calls clone_subtree 0x522afe0 and VecDeque clone 0x5856880; called by the VecDeque clone 0x5855b80", "foundation", "rust-core"),
    0x4fd73d0: ('core (rustc 1.95.0) <core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::Iter<([u8; 32], V72)>> as Iterator>::try_fold, the Take half of VecDeque::write_iter_wrapping, for the small store of an L1Map<[u8; 32], V72> (32-byte key, 72-byte value: an L1Map with 96-byte entries, then a Result<[u8; 32], ()>-like enum; layout stand-in V72 of RE-001-node115-alloc-l1map-set-clone-subtree, whose tree form is clone_subtree 0x521bdc0; owning map not identified); calls clone_subtree 0x521a4f0 and VecDeque clone 0x58396d0; called by the VecDeque clone 0x584c980', "foundation", "rust-core"),
    0x4fdae40: ('core (rustc 1.95.0) <core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::Iter<([u8; 64], W8b)>> as Iterator>::try_fold, the Take half of VecDeque::write_iter_wrapping, for the small store of an L1Map<[u8; 64], W8b> (64-byte key, 72-byte value: a Result-like enum with an 8-aligned 32-byte payload, then an L1Map with 96-byte entries; layout stand-in W8b of RE-001-node115-alloc-l1map-set-clone-subtree, whose tree form is clone_subtree 0x5223ae0; owning map not identified); calls clone_subtree 0x5225e10 and VecDeque clone 0x5848700; called by the VecDeque clone 0x5845240', "foundation", "rust-core"),
    0x4fe0ad0: ('core (rustc 1.95.0) <core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::Iter<([u8; 32], W8)>> as Iterator>::try_fold, the Take half of VecDeque::write_iter_wrapping, for the small store of an L1Map<[u8; 32], W8> (32-byte key, 72-byte value: a Result-like enum with an 8-aligned 32-byte payload, then an L1Map with 96-byte entries; layout stand-in W8 of RE-001-node115-alloc-l1map-set-clone-subtree, whose tree form is clone_subtree 0x5220460; owning map not identified); calls clone_subtree 0x5226870 and VecDeque clone 0x5849e20; called by the VecDeque clone 0x58466a0', "foundation", "rust-core"),
    0x5845e40: ('alloc (rustc 1.95.0) <alloc::collections::vec_deque::VecDeque<R> as Clone>::clone for a 192-byte row R (32-byte Copy field at +0, u64 at +0x20, Option<{bytes::Bytes, 32 bytes, 20 bytes}> at +0x28 with the niche in the Bytes vtable, three 20-byte fields at +0x80, +0x94, +0xa8; layout stand-in R192, real type and owning map not identified); body equal outside relocations, but its three row-type callees are DIFFERING stand-in monomorphizations: the slice try_fold (node 0x4fdbd10, 1290 B; probe 1192 B), the row-copy closure called 4 times (node 0x561b850, 481 B; probe 464 B) and drop_in_place<VecDeque<R>> (node 94 B; probe 564 B); called by the 40 KB clone 0x55ea030', "foundation", "rust-alloc", "rustc 1.95.0 ThinLTO build (library codegen-units 3) of an MIT probe with bytes 1.11.1 and tikv-jemallocator 0.6.0 (harness-h, row stand-ins from RE-010-i3919-exchange-l1map-row-clones types.rs); R192 is a layout stand-in"),
    0x4fde0d0: ("core (rustc 1.95.0) <core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::Iter<(User, String)>> as Iterator>::try_fold, the Take half of VecDeque::write_iter_wrapping, for the small store of an L1Map<User, String> (User = 20-byte Address; inferred owner Exchange::user_to_display_name); called by VecDeque<(User, String)>::clone 0x5831c90", "foundation", "rust-core"),
    0x4fe05c0: ("core (rustc 1.95.0) <core::iter::adapters::cloned::Cloned<alloc::collections::vec_deque::Iter<(User, Vec<u64>)>> as Iterator>::try_fold, the Take half of VecDeque::write_iter_wrapping (User = 20-byte Address stand-in, u64 = layout stand-in for an 8-byte Copy element; owning map not identified); called by VecDeque::clone 0x5851d00", "foundation", "rust-core"),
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

CALLEE_STANDINS = {0x4fd6d30, 0x4fd73d0, 0x4fd8ae0, 0x4fdae40, 0x4fe0ad0, 0x5845e40}  # bodies equal outside relocation fields; callees are other stand-in monomorphizations

def clean(hit, va=None):
    if hit["unverified"]: return False
    if not hit["differs"]: return True
    return va in CALLEE_STANDINS and all(r["outcome"] != "differs" or r["detail"].startswith("callee ") for r in hit["resolution"])

def record(dirs):
    best = matches(dirs, False); rows = []; blob = b""; img = Image()
    for va, hits in sorted(best.items()):
        h = hits[0]
        if va not in WANTED: continue
        if not clean(h, va):
            print("left out", hex(va), h["end"] - va, "differs", h["differs"], "unverified", h["unverified"]); continue
        body = bytes.fromhex(h["body"])
        rows.append({"id": f"{PREFIX}-{va:x}", "start": va, "end": h["end"], "symbol": h["symbol"], "demangled": sorted({x["demangled"] for x in hits if clean(x, va)}),
            "source_offset": len(blob), "source_body_sha256": sha(body),
            "target_body_sha256": sha(img.at(va, h["end"])), "relocations": h["relocations"],
            "callee_differences": sorted(r["detail"] for r in h["resolution"] if r["outcome"] == "differs"), "resolution": [{k: r[k] for k in ("offset", "detail", "field_target")} for r in h["resolution"]]})
        blob += body
    (HERE / "bodies.bin").write_bytes(blob)
    doc = {"target_sha256": TARGET, "bodies_sha256": sha(blob), "records": rows}
    doc["totals"] = check(doc, blob, img)
    (HERE / "census.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    windows = [{"id": r["id"], "label": WANTED[r["start"]][0],
        "component": WANTED[r["start"]][1], "dependency": WANTED[r["start"]][2], "target": "node115", "start": r["start"], "end": r["end"],
        "target_body_sha256": r["target_body_sha256"],
        "source": {"path": NAME + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"],
                   "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
        "source_kind": (WANTED[r["start"]][3] if len(WANTED[r["start"]]) > 3 else "rustc 1.95.0 ThinLTO build (library codegen-units 2) of an MIT probe with tikv-jemallocator 0.6.0; User is a layout-equivalent [u8; 20] newtype"),
        "boundary_basis": "Complete node 115 .text FDE and complete post-ThinLTO compiler function", "evidence": NAME + "/census.json",
        "relocations": {"path": NAME + "/census.json", "pointer": ["records", i, "relocations"]}} for i, r in enumerate(rows)]
    SHARD.write_text(json.dumps({"schema_version": 1, "windows": windows}, separators=(",", ":")) + "\n", encoding="utf-8")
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
    return json.loads((HERE / "census.json").read_text(encoding="utf-8")), (HERE / "bodies.bin").read_bytes()

def verify(doc=None, blob=None):
    if doc is None: doc, blob = load()
    t = check(doc, blob); assert t == doc["totals"]
    return t

def rebuild(dirs):
    doc, blob = load(); best = matches(dirs, True); bad = 0
    for r in doc["records"]:
        body = blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]].hex()
        if not any(h["symbol"] == r["symbol"] and h["body"] == body and h["relocations"] == r["relocations"] and clean(h, r["start"])
                   for h in best.get(r["start"], [])):
            bad += 1; print("not rebuilt", hex(r["start"]))
    assert not bad
    print("rebuilt", len(doc["records"]), "of", len(doc["records"]), "recorded bodies with the same relocations; every reference equal except the callee differences listed in census.json")

def self_test(doc=None, blob=None):
    if doc is None: doc, blob = load()
    verify(doc, blob); caught = 0
    def flip(d, b): b[0] ^= 1; d["bodies_sha256"] = sha(bytes(b)); d["records"][0]["source_body_sha256"] = sha(bytes(b[:d["records"][0]["end"] - d["records"][0]["start"]]))
    def bound(d, b): d["records"][0]["end"] -= 1
    def reloc(d, b): next(r for r in d["records"] if r["relocations"])["relocations"].pop()
    def place(d, b): next(r for r in d["records"] if r["resolution"])["resolution"][0]["field_target"] += 16
    def swap(d, b): d["records"][0]["start"] += 16; d["records"][0]["end"] += 16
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
