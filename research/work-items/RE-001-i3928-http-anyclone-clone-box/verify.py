"""RE-001 #3928. Match http::extensions AnyClone::clone_box of a 17-byte, align-1 Clone type in #115 (0x25ebd70).

verify.py                recheck the retained body against #115 (no build)
verify.py BUILD          the compiled function of BUILD (build.sh output) must reproduce records.json
verify.py --write BUILD  regenerate records.json and bodies.bin from BUILD
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "bytes_visit_seq_cgu_target", HERE.parent / "RE-001-node115-foundation-bytes-visit-seq-cgu/target.py")
_target = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_target)
Target, base = _target.Target, _target.base
match, require, SHA = base.match, base.require, base.SHA
ROLE = "<IpAddr as AnyClone>::clone_box"
START = 0x25EBD70
VTABLE = 0x6433038
SLOTS = ["<IpAddr as Any>::type_id", ROLE, "<IpAddr as AnyClone>::as_any",
         "<IpAddr as AnyClone>::as_any_mut", "<IpAddr as AnyClone>::into_any"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def replay(models):
    target = Target()
    matches = [m for m in models if m["role"] == ROLE]
    require(len(matches) == 1, f"build has {len(matches)} {ROLE} models")
    m = matches[0]
    code = target.code(START)
    require(len(code) == len(m["body"]) // 2, f"length {len(code)} vs {len(m['body']) // 2}")
    edges = match(m, code, START, target.image)
    require(edges is not None, "differs outside relocation fields")
    body = bytes.fromhex(m["body"])
    fixed = {f["offset"] + j for f in m["fields"] for j in range(4)}
    record = dict(
        start=START, end=START + len(code), role=ROLE, model=0, source_offset=0,
        target_body_sha256=digest(code), source_body_sha256=digest(body),
        raw_equal=sum(a == b for a, b in zip(code, body)), outside=len(code) - len(fixed),
        callees=[dict(role=r, target=d) for r, d in sorted(set(edges))],
        relocations=[dict(offset=f["offset"], type=f["kind"], addend=f["addend"]) for f in m["fields"]])
    return dict(target_sha256=SHA, models=[m], records=[record])


def recheck(proof):
    target = Target()
    (r,), m = proof["records"], proof["models"][0]
    code, body = target.code(START), bytes.fromhex(m["body"])
    edges = match(m, code, START, target.image)
    require(edges is not None and target.fdes[START] == r["end"], "differs")
    require({(a, b) for a, b in edges} == {(c["role"], c["target"]) for c in r["callees"]}, "callees")
    slots = {c["role"]: c["target"] for c in r["callees"]}
    require([slots[s] for s in SLOTS] == [0x25E7530, START, 0x25EBD50, 0x25EBD40, 0x25EBD60], "vtable slots")
    require((digest(code), digest(body)) == (r["target_body_sha256"], r["source_body_sha256"]), "digests")
    require(sum(a == b for a, b in zip(code, body)) == r["raw_equal"], "raw equal")
    same = [s for s, e in target.fdes.items() if e - s == r["end"] - r["start"]]
    hits = [s for s in same if match(m, target.code(s), s, target.image) is not None]
    require(hits == [START], "another copy")
    return len(same), hits


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", nargs="?", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.build:
        proof = replay(base.extract(args.build))
        if args.write:
            records.write_text(json.dumps(proof, separators=(",", ":")) + "\n")
            bodies.write_bytes(base.image_of(proof["models"]))
        require(json.loads(records.read_bytes()) == proof, "packet drift")
    proof = json.loads(records.read_bytes())
    require(bodies.read_bytes() == base.image_of(proof["models"]), "bodies drift")
    n, hits = recheck(proof)
    r = proof["records"][0]
    print(f"{START:#x}: {n} #115 FDEs of this length, matching: {' '.join(hex(h) for h in hits)}")
    print(f"{r['start']:#x}..{r['end']:#x} {r['end'] - r['start']} bytes, raw equal {r['raw_equal']}, "
          f"outside {len(r['relocations'])} relocation fields {r['outside']} all equal, callees and vtable slots "
          + ", ".join(f"{c['role']}={c['target']:#x}" for c in r["callees"]))


if __name__ == "__main__":
    main()
