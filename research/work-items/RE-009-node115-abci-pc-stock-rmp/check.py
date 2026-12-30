"""Pc writers 0x2bbb0b0 / 0x2bbb250 rebuilt with stock rmp-serde 1.3.0 (type in its own crate), issue 3923.

check.py               verify result.json against the committed RE-002-node115-pc-field-writers bodies and the capture
check.py --write BUILD select both bodies from build.sh output (BUILD/u16) and write result.json
The captured binary is read as data and never run.
"""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require  # noqa: E402

OLD = runpy.run_path(str(HERE.parent / "RE-002-node115-deps-pc-serialize/census.py"))
WRITERS = HERE.parent / "RE-002-node115-pc-field-writers"
SYMBOL = "_ZN8pc_types1_69_$LT$impl$u20$serde_core..ser..Serialize$u20$for$u20$pc_types..Pc$GT$9serialize"
TARGETS = ((0x2BBB0B0, 403), (0x2BBB250, 680))


def digest(data):
    return sha256(data).hexdigest()


def bodies(build):
    found = {}
    for path in sorted((Path(build) / "u16/release/deps").glob("pc-*.o")):
        for names, body, rels in OLD["helper"]["object_functions_xindex"](path.read_bytes()):
            for n in names:
                if n.startswith(SYMBOL):
                    found.setdefault(len(body), (n, bytes(body), tuple(rels)))
    return found


def writers_bodies():
    doc = json.loads((WRITERS / "census.json").read_bytes())
    blob = (WRITERS / "bodies.bin").read_bytes()
    out = {}
    for r in doc["records"]:
        body = blob[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]]
        require(digest(body) == r["source_body_sha256"], "committed pc-field-writers body digest")
        out[r["start"]] = body
    return out


def row(start, size, body, rels, symbol):
    data, shift, frames = OLD["image"]()
    require(frames.get(start) == start + size and len(body) == size, "complete FDE and body of equal length")
    target = data[start + shift:start + shift + size]
    res = compare(body, target, OLD["fields"](rels))
    return dict(start=start, end=start + size, symbol=symbol, source_body_sha256=digest(body),
                target_body_sha256=digest(target), raw_equal_bytes=res["raw_equal_bytes"],
                relocation_qualified=res["relocation_qualified"],
                non_relocation_difference_offsets=res["non_relocation_difference_offsets"],
                relocations=OLD["fields"](rels))


def write(build):
    found, prior, records = bodies(build), writers_bodies(), []
    for start, size in TARGETS:
        require(size in found, "probe body of the target length")
        symbol, body, rels = found[size]
        r = row(start, size, body, rels, symbol)
        r["equals_pc_field_writers_body"] = body == prior[start]
        records.append(r)
    doc = dict(target_sha256=OLD["NODE"], rmp_serde="1.3.0 unmodified", records=records)
    (HERE / "result.json").write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")


def verify():
    doc = json.loads((HERE / "result.json").read_bytes())
    require(doc["target_sha256"] == OLD["NODE"], "target digest")
    prior = writers_bodies()
    out = []
    require(len(doc["records"]) == len(TARGETS), "scope")
    for r, (start, size) in zip(doc["records"], TARGETS):
        require((r["start"], r["end"]) == (start, start + size), "scope")
        require(r["symbol"].startswith(SYMBOL), "probe symbol")
        body = prior[start]
        require(r["equals_pc_field_writers_body"] is True and digest(body) == r["source_body_sha256"],
                "stock-rmp body equals the committed pc-field-writers body")
        rels = tuple((f["offset"], f["kind"], f["addend"]) for f in r["relocations"])
        fresh = row(start, size, body, rels, r["symbol"])
        fresh["equals_pc_field_writers_body"] = True
        require(fresh == r, "comparison")
        out.append((hex(start), size, r["raw_equal_bytes"], len(r["non_relocation_difference_offsets"]),
                    r["relocation_qualified"]))
    return out


def main(argv):
    if argv[:1] == ["--write"]:
        write(argv[1])
    for x in verify():
        print("verified", *x)


if __name__ == "__main__":
    main(sys.argv[1:])
