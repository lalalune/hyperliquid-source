"""RE-001 #3906. Match the guarded checkpoint removal at #115 0x1502770.

replay.py                         recheck the retained body against #115
replay.py BUILD...                the compiled function must reproduce the retained record
replay.py --write BUILD BUILD     regenerate records.json and bodies.bin from the builds
replay.py --control BUILD         the single-caller control must differ
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "rmp_struct_readers", HERE.parent / "RE-002-node115-elf-rmp-struct-readers/replay.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
match, require, SHA = base.match, base.require, base.SHA
START, END, ROLE = 0x1502770, 0x15027c5, "remove_dir_if_dir"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def model_of(build):
    found = [m for m in base.extract(build) if m["role"] == ROLE]
    require(len(found) == 1, f"{build}: one {ROLE}")
    return found[0], base.extract(build)


def record(model, models, image):
    code = image.read(START, END - START, ".text")
    require(image.fdes[START] == END, "FDE")
    edges = match(model, code, START, image)
    require(edges is not None, "the compiled function differs from #115")
    by_role = {}
    for m in models:
        by_role.setdefault(m["role"], []).append(m)
    callees = []
    for role, dest in sorted(set(edges)):
        n = image.fdes.get(dest, dest) - dest
        callees.append(dict(role=role, target=dest, equal=None if role not in by_role else n > 0 and any(
            len(m["body"]) == 2 * n and match(m, image.read(dest, n, ".text"), dest, image) is not None
            for m in by_role[role])))
    body = bytes.fromhex(model["body"])
    fixed = {f["offset"] + j for f in model["fields"] for j in range(4)}
    return dict(start=START, end=END, role=ROLE, target_body_sha256=digest(code), source_body_sha256=digest(body),
                raw_equal=sum(a == b for a, b in zip(code, body)), outside=len(body) - len(fixed), callees=callees,
                relocations=[dict(offset=f["offset"], type=f["kind"], addend=f["addend"]) for f in model["fields"]])


def recheck(proof, image):
    m, r = proof["model"], proof["record"]
    code = image.read(START, END - START, ".text")
    edges = match(m, code, START, image)
    require(edges is not None and image.fdes[START] == END, "differs")
    require({(a, b) for a, b in edges} == {(c["role"], c["target"]) for c in r["callees"]}, "callees")
    require((digest(code), digest(bytes.fromhex(m["body"]))) == (r["target_body_sha256"], r["source_body_sha256"]), "digests")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--control", action="store_true")
    parser.add_argument("--callees", action="store_true")
    args = parser.parse_args()
    image = base.readers.Image()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.callees:
        proof = json.loads(records.read_bytes())
        for build in args.builds:
            for c in proof["record"]["callees"]:
                for m in [m for m in base.extract(build) if m["role"] == c["role"]]:
                    body = bytes.fromhex(m["body"])
                    n = image.fdes[c["target"]] - c["target"]
                    code = image.read(c["target"], n, ".text")
                    fixed = {f["offset"] + j for f in m["fields"] for j in range(4)}
                    diff = sum(1 for i in range(min(n, len(body))) if i not in fixed and body[i] != code[i])
                    print("callee", hex(c["target"]), c["role"], "length", len(body), "target", n,
                          "differing outside relocations", diff if n == len(body) else None, flush=True)
        return
    if args.control:
        for build in args.builds:
            m, _ = model_of(build)
            code = image.read(START, END - START, ".text")
            fixed = {f["offset"] + j for f in m["fields"] for j in range(4)}
            body = bytes.fromhex(m["body"])
            diff = [i for i in range(min(len(body), len(code))) if i not in fixed and body[i] != code[i]]
            require(match(m, code, START, image) is None, "control matches")
            print("control", build.name, "length", len(body), "bytes differing outside relocations", len(diff),
                  "first at", hex(diff[0]) if diff else None, flush=True)
        return
    for build in args.builds:
        m, models = model_of(build)
        proof = dict(target_sha256=SHA, model=m, record=record(m, models, image))
        print(build.name, "length", len(bytes.fromhex(m["body"])), "matches", flush=True)
        if args.write:
            records.write_text(json.dumps(proof, separators=(",", ":")) + "\n")
            bodies.write_bytes(bytes.fromhex(m["body"]))
        require(json.loads(records.read_bytes()) == proof, "packet drift")
    proof = json.loads(records.read_bytes())
    require(bodies.read_bytes() == bytes.fromhex(proof["model"]["body"]), "bodies drift")
    recheck(proof, image)
    r = proof["record"]
    print(HERE.name, SHA, "builds", len(args.builds), flush=True)
    print("window", hex(r["start"]), hex(r["end"]), "bytes", r["end"] - r["start"], "outside relocations",
          r["outside"], "raw equal", r["raw_equal"], "relocation fields", len(r["relocations"]), flush=True)
    known = [c for c in r["callees"] if c["equal"] is not None]
    print("referenced functions", len(r["callees"]), "defined by the build", len(known),
          "with the body of the compiled function", sum(c["equal"] for c in known), flush=True)
    for c in r["callees"]:
        print(" ", hex(c["target"]), c["equal"], c["role"], flush=True)


if __name__ == "__main__":
    main()
