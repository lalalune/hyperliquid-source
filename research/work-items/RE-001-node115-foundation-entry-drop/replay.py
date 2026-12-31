"""RE-001 #3906. Match both copies of the base process-entry drop glue at #115 0x1569d40 and 0x1538160.

replay.py                         recheck the retained body against #115
replay.py BUILD...                the compiled function must reproduce the retained records
replay.py --write BUILD BUILD     regenerate records.json and bodies.bin from two builds (16 and 1 codegen units)
replay.py --control BUILD         the drop-order control must differ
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
WINDOWS, ROLE = [(0x1569d40, 0x1569ec9), (0x1538160, 0x15382e9)], "drop_in_place::<Entry>"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def model_of(build):
    models = base.extract(build)
    found = [m for m in models if m["role"] == ROLE]
    require(len(found) == 1, f"{build}: one {ROLE}")
    return found[0], models


def record(model, models, image, start, end):
    code = image.read(start, end - start, ".text")
    require(image.fdes[start] == end, "FDE")
    edges = match(model, code, start, image)
    require(edges is not None, f"the compiled function differs from #115 at {start:#x}")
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
    return dict(start=start, end=end, role=ROLE, target_body_sha256=digest(code), source_body_sha256=digest(body),
                raw_equal=sum(a == b for a, b in zip(code, body)), outside=len(body) - len(fixed), callees=callees,
                relocations=[dict(offset=f["offset"], type=f["kind"], addend=f["addend"]) for f in model["fields"]],
                source_offset=0)


def recheck(proof, image):
    m = proof["model"]
    require([(r["start"], r["end"]) for r in proof["records"]] == WINDOWS, "windows")
    for r in proof["records"]:
        require(r["source_offset"] == 0, "shared body offset")
        start, end = r["start"], r["end"]
        code = image.read(start, end - start, ".text")
        edges = match(m, code, start, image)
        require(edges is not None and image.fdes[start] == end, f"differs at {start:#x}")
        require({(a, b) for a, b in edges} == {(c["role"], c["target"]) for c in r["callees"]}, "callees")
        require((digest(code), digest(bytes.fromhex(m["body"]))) == (r["target_body_sha256"], r["source_body_sha256"]),
                "digests")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--control", action="store_true")
    args = parser.parse_args()
    image = base.readers.Image()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.control:
        for build in args.builds:
            m, _ = model_of(build)
            start, end = WINDOWS[0]
            code = image.read(start, end - start, ".text")
            fixed = {f["offset"] + j for f in m["fields"] for j in range(4)}
            body = bytes.fromhex(m["body"])
            diff = [i for i in range(min(len(body), len(code))) if i not in fixed and body[i] != code[i]]
            require(len(body) != len(code) or match(m, code, start, image) is None, "control matches")
            print("control", build.name, "length", len(body), "bytes differing outside relocations", len(diff),
                  "first at", hex(diff[0]) if diff else None, flush=True)
        return
    for build in args.builds:
        m, models = model_of(build)
        proof = dict(target_sha256=SHA, model=m, records=[record(m, models, image, a, b) for a, b in WINDOWS])
        print(build.name, "length", len(bytes.fromhex(m["body"])), "matches", len(WINDOWS), "windows", flush=True)
        if args.write:
            records.write_text(json.dumps(proof, separators=(",", ":")) + "\n")
            bodies.write_bytes(bytes.fromhex(m["body"]))
        require(json.loads(records.read_bytes()) == proof, "packet drift")
    proof = json.loads(records.read_bytes())
    require(bodies.read_bytes() == bytes.fromhex(proof["model"]["body"]), "bodies drift")
    recheck(proof, image)
    print(HERE.name, SHA, "builds", len(args.builds), flush=True)
    for r in proof["records"]:
        print("window", hex(r["start"]), hex(r["end"]), "bytes", r["end"] - r["start"], "outside relocations",
              r["outside"], "raw equal", r["raw_equal"], "relocation fields", len(r["relocations"]), flush=True)
        known = [c for c in r["callees"] if c["equal"] is not None]
        print("  referenced functions", len(r["callees"]), "defined by the build", len(known),
              "with the body of the compiled function", sum(c["equal"] for c in known), flush=True)
        for c in r["callees"]:
            print("   ", hex(c["target"]), c["equal"], c["role"], flush=True)


if __name__ == "__main__":
    main()
