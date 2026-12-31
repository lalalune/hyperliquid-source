"""RE-001 #3906. Match the 180-second start grace predicate at #115 0x1547310.

replay.py                         recheck the retained body against #115
replay.py BUILD...                the compiled function must reproduce the retained record
replay.py --write BUILD           regenerate records.json and bodies.bin from the 16-unit build
replay.py --control BUILD...      the 1-unit build and the Sample-order control must differ
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "rmp_struct_readers", HERE.parent / "RE-002-node115-elf-rmp-struct-readers/replay.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
shared_match, require, SHA = base.match, base.require, base.SHA
START, END, ROLE = 0x1547310, 0x15474c1, "in_start_grace"
STARTED = 0x64f00f0


def digest(data):
    return hashlib.sha256(data).hexdigest()


def statics(build):
    """In-symbol offsets of the PC32 references from ROLE to the static STARTED, by field offset."""
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    out = {}
    for path in sorted((build / "objects").glob("*.o")):
        with open(path, "rb") as fh:
            elf = ELFFile(fh)
            for sec in elf.iter_sections():
                if not isinstance(sec, RelocationSection) or not sec.name.endswith("14in_start_grace"):
                    continue
                syms = elf.get_section(sec["sh_link"])
                for r in sec.iter_relocations():
                    sym = syms.get_symbol(r["r_info_sym"])
                    name = elf.get_section(sym["st_shndx"]).name if sym["st_info"]["type"] == "STT_SECTION" else sym.name
                    if r["r_info_type"] == 2 and name.endswith("7STARTED"):
                        out[r["r_offset"]] = r["r_addend"] + 4
    return out


def model_of(build):
    rows = [base.settled(m) for m in base.readers.Objects(build / "objects").functions()]
    found = [m for m in rows if m["role"] == ROLE]
    require(len(found) == 1, f"{build}: one {ROLE}")
    model, at = found[0], statics(build)
    for f in model["fields"]:
        if "unread" in f:
            require(f["offset"] in at, "every unread field is a reference to STARTED")
            del f["unread"]
            f.update(addend=-4, static="STARTED", at=at[f["offset"]])
    require(sorted(f["offset"] for f in model["fields"] if "static" in f) == sorted(at), "STARTED references")
    return model, [m for m in rows if not any("unread" in f for f in m["fields"])]


def absolute_location(expected, at, image):
    """A std panic location whose file is the absolute /rustc/<commit>/ path: file, line and column must be equal."""
    file, line, column = expected
    try:
        path = image.read(image.relative[at], int.from_bytes(image.read(at + 8, 8, ".data.rel.ro"), "little"), ".rodata")
        return path == file.encode() and list(struct.unpack("<2I", image.read(at + 16, 8, ".data.rel.ro"))) == [line, column]
    except (ValueError, KeyError):
        return False


def match(model, code, start, image):
    """The shared matcher for every field but the STARTED references, which must share one base."""
    fixed = [f for f in model["fields"] if "static" in f]
    bases = {start + f["offset"] + struct.unpack_from("<i", code, f["offset"])[0] + 4 - f["at"] for f in fixed}
    if bases != {STARTED}:
        return None
    blank = bytearray.fromhex(model["body"])
    for f in fixed:
        blank[f["offset"]:f["offset"] + 4] = code[f["offset"]:f["offset"] + 4]
    for f in model["fields"]:
        if "location" in f and f["location"][0].startswith("/"):
            if not absolute_location(f["location"], start + f["offset"] + struct.unpack_from("<i", code, f["offset"])[0] + 4, image):
                return None
            fixed.append(f)
            blank[f["offset"]:f["offset"] + 4] = code[f["offset"]:f["offset"] + 4]
    rest = [f for f in model["fields"] if f not in fixed]
    return shared_match(dict(model, body=blank.hex(), fields=rest), code, start, image)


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
    args = parser.parse_args()
    image = base.readers.Image()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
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
