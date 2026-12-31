"""RE-001 #3906. Match the BinaryHeap reader that #115 uses for TwapTracker.running_heap over a byte string.

replay.py                         recheck the retained bodies against #115
replay.py BUILD...                the compiled functions must reproduce the retained records
replay.py --write BUILD BUILD     regenerate records.json and bodies.bin from two builds with 16 codegen units
"""
from pathlib import Path
import argparse
import hashlib
import json
import re

from target import HERE, Target, base

match, require, SHA = base.match, base.require, base.SHA
ROLE = re.compile(r"^<<BinaryHeap<_> as Deserialize>::SeqVisitor<Reverse<(\w+)>> as Visitor>"
                  r"::visit_seq::<SeqDeserializer<Copied<Iter<u8>>, Error>>$")
OWNER, FIELD = "TwapTracker", b"running_heap"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def chain(target, start):
    """The one caller (the BinaryHeap reader) and the readers that call it. Each must name TwapTracker and refer to the
    field name running_heap."""
    heap = sorted(target.callers([start])[start])
    require(len(heap) == 1, f"{start:#x}: one caller expected, found {heap}")
    readers = sorted(target.callers(heap)[heap[0]])
    require(readers, f"{heap[0]:#x}: no callers")
    for g in readers:
        require(OWNER in target.reader_names(g), f"{g:#x} does not name {OWNER}")
        require(any(target.text(at).startswith(FIELD) for at in target.leas(g)), f"{g:#x} has no {FIELD!r}")
    return dict(kind="caller chain", heap_reader=heap[0], struct_readers=readers)


def replay(models, starts):
    target = Target()
    fit = [i for i, m in enumerate(models) if ROLE.match(m["role"])]
    require(len(fit) == 1, f"one compiled heap reader expected, found {len(fit)}")
    m = models[fit[0]]
    by_role = {}
    for i, x in enumerate(models):
        by_role.setdefault(x["role"], []).append(i)
    body = bytes.fromhex(m["body"])
    fixed = {f["offset"]+j for f in m["fields"] for j in range(4)}
    records = []
    for start in starts:
        size, code = target.fdes[start] - start, target.code(start)
        edges = match(m, code, start, target.image) if size == len(body) else None
        require(edges is not None, f"{start:#x} differs")
        rows = []
        for role, dest in sorted(set(edges)):
            n = target.fdes.get(dest, dest) - dest
            rows.append(dict(role=role[:300], target=dest, equal=None if role not in by_role else n > 0 and any(
                len(models[i]["body"]) == 2*n and match(models[i], target.code(dest), dest, target.image) is not None
                for i in by_role[role])))
        records.append(dict(
            start=start, end=start+size, type=ROLE.match(m["role"])[1], basis=chain(target, start), model=0,
            source_offset=0, target_body_sha256=digest(code), source_body_sha256=digest(body),
            raw_equal=sum(a == b for a, b in zip(code, body)), outside=size-len(fixed), callees=rows,
            relocations=[dict(offset=f["offset"], type=f["kind"], addend=f["addend"]) for f in m["fields"]]))
    return dict(target_sha256=SHA, models=[m], records=records)


def recheck(proof):
    """The retained model and records against #115, without a build."""
    target = Target()
    m = proof["models"][0]
    body = bytes.fromhex(m["body"])
    for r in proof["records"]:
        start = r["start"]
        code = target.code(start)
        edges = match(m, code, start, target.image)
        require(edges is not None and target.fdes[start] == r["end"], f"{start:#x} differs")
        require({(a[:300], b) for a, b in edges} == {(c["role"], c["target"]) for c in r["callees"]}, "callees")
        require((digest(code), digest(body)) == (r["target_body_sha256"], r["source_body_sha256"]), "digests")
        require(sum(a == b for a, b in zip(code, body)) == r["raw_equal"], "raw equal")
        require(chain(target, start) == r["basis"], "caller chain")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    starts = [int(x, 16) for x in (HERE / "starts.txt").read_text().split()]
    if args.builds:
        compiled = []
        for build in args.builds:
            compiled += [m for m in base.extract(build) if m not in compiled]
        proof = replay(compiled, starts)
        if args.write:
            require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
            records.write_text(json.dumps(proof, separators=(",", ":")) + "\n")
            bodies.write_bytes(base.image_of(proof["models"]))
        require(json.loads(records.read_bytes()) == proof, "packet drift")
    proof = json.loads(records.read_bytes())
    require(bodies.read_bytes() == base.image_of(proof["models"]), "bodies drift")
    recheck(proof)
    rows = proof["records"]
    print(HERE.name, SHA, "builds", len(args.builds), flush=True)
    print("windows", len(rows), "bytes", sum(r["end"]-r["start"] for r in rows), "outside relocations",
          sum(r["outside"] for r in rows), "raw equal", sum(r["raw_equal"] for r in rows), flush=True)
    for r in rows:
        print(f"{r['start']:#x} {r['end']-r['start']} raw_equal {r['raw_equal']} heap reader {r['basis']['heap_reader']:#x}",
              "struct readers", " ".join(f"{g:#x}" for g in r["basis"]["struct_readers"]),
              "callees", " ".join(f"{c['target']:#x}={c['equal']}" for c in r["callees"]), flush=True)


if __name__ == "__main__":
    main()
