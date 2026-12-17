"""Reconcile the later same-extent candidates against the Hyper section comparisons."""
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CENSUS = "research/work-items/RE-002-i3929-harness-same-extent-census/"
PREFIX = "research/work-items/RE-002-node115-hashbrown-hyper-"
INPUT = {CENSUS+"bodies.bin": "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
         CENSUS+"census.json": "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"}
SOURCES = {"body": "0247a9c9f574fcf2206851eb0cd8bfb684f74d279c3b0ea25faa32f872ed8e09",
           "extra": "b38f63ff1a2e8455c29be5aced7bf7b54c9a5fd1fac653510f645476e73faa53"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def compare_prior(code, compiler, prior, record, native, report, expected):
    n = len(native)
    require(len(code) == len(compiler) == n == prior["bytes"] == record["length"], "extent")
    require(digest(code) == prior["source_body_sha256"] and
            digest(compiler) == record["unlinked_sha256"], "earlier and later compiler sections")
    require(digest(native) == prior["target_body_sha256"] == record["linked_sha256"], "target body")
    fields = prior["relocations"]
    check = compare(code, native, fields)
    for key in ("raw_equal", "raw_equal_bytes", "equal_non_relocation_bytes", "relocation_qualified"):
        require(check[key] == prior[key], "prior comparison "+key)
    require([(f["offset"], f["kind"], f["addend"], f["width"]) for f in fields] ==
            [(f["offset"], f["kind"], f["addend"], 4) for f in record["fields"]], "field geometry")
    before, after = bytearray(code), bytearray(compiler)
    for field in record["fields"]:
        j, q = field["offset"], field["destination"]
        require(field["kind"] in (2, 4, 9) and field["addend"] == -4 and
                before[j:j+4] == after[j:j+4] == bytes(4), "compiler field")
        for b in (before, after):
            struct.pack_into("<i", b, j, q-prior["start"]-j-4)
    delta = [[i, x, y] for i, (x, y) in enumerate(zip(before, native, strict=True)) if x != y]
    require(after == native and digest(after) == record["target_body_sha256"], "unmasked placement")
    if expected:
        reject = report["rejected"][str(prior["start"])]
        require(digest(before) == reject["sha256"] and delta == reject["differences"] ==
                report["alternative"]["delta"] and digest(code) == report["alternative"]["sha256"] and
                [d[0] for d in delta] == list(range(244, 250)), "earlier atomic variant")
    else:
        require(code == compiler and before == native, "same compiler example")
    return dict(previous=check, previous_placed_sha256=digest(before), previous_differences=delta,
                linked_sha256=digest(after), fields=len(fields))


def result(archive=ROOT):
    binary = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(binary) == TARGET, "node #115")
    section, = [s for s in sections(binary) if s["name"] == ".text"]
    bias = section["offset"]-section["address"]
    for name, stamp in INPUT.items():
        require(digest((archive/name).read_bytes()) == stamp, "original census")
    census = json.loads((archive/CENSUS/"census.json").read_bytes())
    earlier = (archive/CENSUS/"bodies.bin").read_bytes()
    require(census["target_sha256"] == TARGET and census["bodies_sha256"] == digest(earlier), "census binary")
    active = {r["start"]: (i, r) for i, r in enumerate(census["records"])}
    rows = []
    for tag, stamp in SOURCES.items():
        directory = ROOT/(PREFIX+tag+"-link")
        proof = (directory/"linked-comparison.json").read_bytes()
        require(digest(proof) == stamp, "packet digest")
        report = json.loads(proof)
        compiled = (directory/"compiler-code.bin").read_bytes()
        linked = (directory/"linked-code.bin").read_bytes()
        for record in report["records"]:
            v = int(record["id"].rsplit("-", 1)[1], 16)
            if "component" in record:
                require(str(v) in report["ownership"] and v not in active, "separate first-party row")
                continue
            i, prior = active[v]
            require(prior["id"] == f"node115-i3929-hse-{v:x}" and prior["target"] == "node115" and
                    prior["dependency"] == "vendored-crates" and prior["component"] == "foundation" and
                    prior["end"] == v+record["length"], "scope")
            n, off, local = record["length"], prior["source_offset"], report["sources"][str(v)]["offset"]
            native = binary[v+bias:v+bias+n]
            require(linked[record["offset"]:record["offset"]+n] == native, "linked archive")
            checks = compare_prior(earlier[off:off+n], compiled[local:local+n], prior, record,
                                   native, report, tag == "body")
            rows.append(dict(id=prior["id"], evidence_record=record["id"], start=v, end=v+n, census_index=i,
                             prior_sha256=prior["source_body_sha256"], compiler_sha256=record["unlinked_sha256"],
                             evidence=str((directory/"linked-comparison.json").relative_to(ROOT)),
                             source_body_sha256=record["linked_sha256"],
                             **checks))
    require(len(rows) == 39 and sum(bool(r["previous_differences"]) for r in rows) == 19, "all original claims")
    return (json.dumps(dict(target_sha256=TARGET, inputs=INPUT, reports=SOURCES, records=rows),
                       indent=2, sort_keys=True)+"\n").encode()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=ROOT)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = result(args.archive)
    if args.write:
        (HERE/"prior-comparisons.json").write_bytes(data)
    require((HERE/"prior-comparisons.json").read_bytes() == data, "prior evidence drift")
    print(TARGET, digest(data), "39 existing vendored-crates rows checked")
