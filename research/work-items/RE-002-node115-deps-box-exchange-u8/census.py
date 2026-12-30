"""Compare <Box<Exchange> as Deserialize>::deserialize::<U8Deserializer<rmp_serde::decode::Error>> with node 115.

census.py                 verify census.json and bodies.bin against the authenticated capture
census.py --write BUILD   select the probe body from build.sh output (BUILD/u16) and write both files
"""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REL = HERE.relative_to(ROOT).as_posix()
helper = runpy.run_path(str(HERE.parent / "RE-002-i3929-serde-content-visitor-census/census.py"))
SYMBOL = ("_ZN10serde_core2de5impls84_$LT$impl$u20$serde_core..de..Deserialize$u20$for$u20$alloc..boxed.."
          "Box$LT$T$GT$$GT$11deserialize")
SIZE = 172
# start, caller FDE, call site in the caller, component, note
TARGETS = ((0x2B81720, 0x180BBF0, 0x180BC2D, "abci",
            "called only from AbciStateDe visit_seq 0x180bbf0, reached from the AbciStateDe any_inner 0x1b44f30"),
           (0x3B926B0, 0x2F909A0, 0x2F909DD, "abci",
            "called only from AbciStateDe visit_seq 0x2f909a0, reached from the AbciStateDe any_inner 0x3266520"))
ALLOC_SITE = 0x1B450F1  # mov edi, 0x27a8 before the allocation call in any_inner 0x1b44f30


def digest(data):
    return sha256(data).hexdigest()


def image():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == NODE, "target digest")
    text, _, _, frames = helper["load_node115_elf"](data)
    return data, text["offset"] - text["address"], frames


def facts(data, shift, frames, start, caller, site):
    """Target facts behind the attribution: complete FDEs, the call edge and the 0x27a8 allocation size."""
    require(frames.get(start) == start + SIZE and caller in frames, "complete FDEs")
    require(caller <= site < frames[caller] and data[site + shift] == 0xE8, "call site inside the caller")
    rel = struct.unpack_from("<i", data, site + shift + 1)[0]
    require(site + 5 + rel == start, "call edge to the window")
    require(data[ALLOC_SITE + shift:ALLOC_SITE + shift + 5] == bytes.fromhex("bfa8270000"), "mov edi, 0x27a8")
    body = data[start + shift:start + shift + SIZE]
    require(body.count(bytes.fromhex("4881ec00100000")) == 2 and bytes.fromhex("4881ec00080000") in body,
            "0x2800-byte frame probes")
    return dict(caller=caller, call_site=site, frame_bytes=0x2800)


def candidates(build):
    found = []
    for path in sorted((Path(build) / "u16/release/deps").glob("bxp-*.o")):
        for names, body, rels in helper["object_functions_xindex"](path.read_bytes()):
            if len(body) == SIZE and any(n.startswith(SYMBOL) for n in names):
                found.append((sorted(names)[0], bytes(body), tuple(rels)))
    return found


def fields(rels):
    return [dict(offset=o, width=4, kind=k, addend=a) for o, k, a in rels]


def select(build):
    data, shift, frames = image()
    found = candidates(build)
    require(len(found) == 1, "exactly one 172-byte Box<T>::deserialize instance in the probe")
    symbol, body, rels = found[0]
    records = []
    for start, caller, site, component, note in TARGETS:
        target = data[start + shift:start + shift + SIZE]
        res = compare(body, target, fields(rels))
        records.append(dict(
            start=start, end=start + SIZE, symbol=symbol, component=component, note=note, source_offset=0,
            source_body_sha256=digest(body), target_body_sha256=digest(target), **facts(data, shift, frames, start, caller, site),
            raw_equal_bytes=res["raw_equal_bytes"], relocation_qualified=res["relocation_qualified"],
            non_relocation_difference_offsets=res["non_relocation_difference_offsets"], relocations=fields(rels)))
    return body, dict(target_sha256=NODE, bodies_sha256=digest(body), records=records)


def verify(doc, blob):
    data, shift, frames = image()
    require(doc["target_sha256"] == NODE and digest(blob) == doc["bodies_sha256"], "stored digests")
    require([(r["start"], r["end"], r["component"], r["note"]) for r in doc["records"]]
            == [(t[0], t[0] + SIZE, t[3], t[4]) for t in TARGETS], "scope")
    out = []
    for r, (start, caller, site, _, _) in zip(doc["records"], TARGETS):
        body, target = blob[r["source_offset"]:r["source_offset"] + SIZE], data[start + shift:start + SIZE + shift]
        require(len(body) == SIZE and digest(body) == r["source_body_sha256"], "source body digest")
        require(digest(target) == r["target_body_sha256"], "target body digest")
        require(r["symbol"].startswith(SYMBOL), "probe symbol")
        f = facts(data, shift, frames, start, caller, site)
        require(all(r[k] == v for k, v in f.items()), "target facts")
        res = compare(body, target, r["relocations"])
        require(res["raw_equal_bytes"] == r["raw_equal_bytes"]
                and res["relocation_qualified"] == r["relocation_qualified"]
                and res["non_relocation_difference_offsets"] == r["non_relocation_difference_offsets"], "comparison")
        out.append((hex(start), SIZE, res["raw_equal_bytes"], len(res["non_relocation_difference_offsets"]),
                    res["relocation_qualified"]))
    return out


def windows(doc):
    return [dict(
        id=f"node115-deps-box-exchange-u8-{r['start']:x}",
        label=("<Box<AbciStateDe.exchange> as serde_core::de::Deserialize>::deserialize::<serde_core::de::value::"
               "U8Deserializer<rmp_serde::decode::Error>> (invalid_type Unsigned; dead 0x27a8-byte Result slot), "
               + r["note"]),
        component=r["component"], dependency="vendored-crates", target="node115", start=r["start"], end=r["end"],
        target_body_sha256=r["target_body_sha256"],
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=r["source_offset"], length=SIZE,
                    body_sha256=r["source_body_sha256"]),
        source_kind=("rustc 1.95.0 ThinLTO build (16 codegen units) of serde_core 1.0.229 Box<T>::deserialize for a "
                     "0x27a8-byte layout stand-in, rmp-serde 1.3.0 error type"),
        boundary_basis="Complete .eh_frame .text FDE and complete compiler function",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["records", i, "relocations"]))
        for i, r in enumerate(doc["records"])]


def main(argv):
    if argv[:1] == ["--write"]:
        blob, doc = select(argv[1])
        (HERE / "bodies.bin").write_bytes(blob)
        (HERE / "census.json").write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")
    doc = json.loads((HERE / "census.json").read_bytes())
    for row in verify(doc, (HERE / "bodies.bin").read_bytes()):
        print("verified", *row)


if __name__ == "__main__":
    main(sys.argv[1:])
