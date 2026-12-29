"""RE-002 #3929. Compare list and insertion-ordered index visitors and check every edge."""
from collections import Counter
from pathlib import Path
import argparse
import importlib.util
import json
import re
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "root_visitors", HERE.parent / "RE-002-node115-elf-root-visitors/replay.py")
visitors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitors)
require, digest, SHA, CONSTRUCTORS = (
    visitors.require, visitors.digest, visitors.SHA, visitors.CONSTRUCTORS)
GROUPS = HERE.parent / "RE-002-node115-elf-root-groups/records.json"

PC32, PLT32, GOTPCREL = 2, 4, 9
# Allocator, unwinder, growth and u64 leaf entries identified by earlier #115 packets.
IMPORTS = {"malloc": 0x6355830, "sdallocx": 0x635de30, "handle_error": 0x141e264,
           "grow_one": 0x43bbbf0, "u64_visit": 0x14199b0, "u64_children": 0x14196d0}


def role(name):
    if name in ("malloc", "sdallocx"):
        return name
    for text, value in (("handle_error", "handle_error"), ("grow_one", "grow_one"),
                        ("Visit$GT$5visit", "u64_visit"), ("Visit$GT$8children", "u64_children")):
        if text in name:
            return value
    raise ValueError("unexpected import " + name)


def extract(directory):
    """Visitor bodies, receiver sizes and named edges of both payload classes."""
    out = []
    for kind in ("large", "small"):
        bodies, sizes = {}, {}
        for path in sorted((directory / kind / "objects").glob("*.o")):
            with path.open("rb") as stream:
                elf = ELFFile(stream)
                symbols = elf.get_section_by_name(".symtab")
                for sym in symbols.iter_symbols():
                    m = re.fullmatch(r"(root|size)_(\d+)", sym.name)
                    if not m or sym["st_shndx"] == "SHN_UNDEF":
                        continue
                    section = elf.get_section(sym["st_shndx"])
                    if m[1] == "size":
                        sizes[int(m[2])], = struct.unpack_from("<Q", section.data(), sym["st_value"])
                        continue
                    require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                            and sym["st_size"] == section.data_size, "STT_FUNC size")
                    names, fields = {}, []
                    rela = elf.get_section_by_name(".rela" + section.name)
                    for r in sorted(rela.iter_relocations(), key=lambda r: r["r_offset"]):
                        ref = symbols.get_symbol(r["r_info_sym"])
                        f = dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"])
                        if f["kind"] == GOTPCREL:
                            f["role"] = role(ref.name)
                        elif f["kind"] == PC32:
                            home = elf.get_section(ref["st_shndx"])
                            require(home.name.startswith(".data.rel.ro"), "vtable section")
                            base = ref["st_value"] + r["r_addend"] + 4
                            f["leaf"] = [names.setdefault((home.name, base), len(names)),
                                         *struct.unpack_from("<2Q", home.data(), base + 8)]
                        else:
                            require(f["kind"] == PLT32, "call edge")
                            group = (ref["st_info"]["type"] == "STT_SECTION" and
                                     "5group" in elf.get_section(ref["st_shndx"]).name)
                            require(group or ref.name == "_Unwind_Resume", "call name")
                            f["role"] = "group" if group else "resume"
                        fields.append(f)
                    bodies[int(m[2])] = dict(payload=kind, body=section.data().hex(), fields=fields)
        require(bodies and set(bodies) == set(sizes) == set(range(len(bodies))), "visitor population")
        for n in sorted(bodies):
            count = 3 if any(f.get("leaf", [0])[0] == 2 for f in bodies[n]["fields"]) else 2
            out.append(dict(receiver=sizes[n], count=count, **bodies[n]))
    return out


def helpers():
    """Payload class and child count of the matched child-list helpers."""
    proof = json.loads(GROUPS.read_bytes())
    require(proof["target_sha256"] == SHA, "helper target")
    return {r["start"]: (proof["models"][r["model"]]["payload"], r["count"])
            for r in proof["records"]}


def match(model, code, start, image, groups):
    """Resolved edges of one FDE, or None if an unmasked byte or a layout differs."""
    body = bytes.fromhex(model["body"])
    covered = {f["offset"]+i for f in model["fields"] for i in range(4)}
    if len(body) != len(code) or any(
            a != b for i, (a, b) in enumerate(zip(body, code)) if i not in covered):
        return None
    edges, leaves = [], {}
    for f in model["fields"]:
        value, = struct.unpack_from("<i", code, f["offset"])
        dest = start + f["offset"] + value - f["addend"]
        if f["kind"] == GOTPCREL:
            dest = image.relative.get(dest)
            require(dest == IMPORTS[f["role"]], f["role"])
        elif "leaf" in f:
            ident, size, align = f["leaf"]
            if image.vtable(dest) != [size, align] or leaves.setdefault(ident, dest) != dest:
                return None
        elif f["role"] == "group":
            require(dest in groups and groups[dest][1] == model["count"], "group child count")
        else:
            require(image.read(dest, 2, ".plt") == b"\xff\x25", "unwind stub")
        edges.append(dest)
    return edges if len(set(leaves.values())) == len(leaves) else None


def population():
    """Receiver size and child count of each visitor paired with a matched constructor."""
    rows = {}
    for row in json.loads(CONSTRUCTORS.read_bytes())["records"]:
        for _, _, size, align, visit in row["descriptors"]:
            if align == 8:
                rows.setdefault(visit, set()).add((size, row["count"]))
    return rows


def replay(models):
    image, groups = visitors.Image(), helpers()
    shapes = {(m["receiver"], m["count"]) for m in models}
    candidates = {v: s for v, s in population().items() if s & shapes}
    rows = []
    for start, shape in sorted(candidates.items()):
        end = image.fdes[start]
        code = image.read(start, end-start, ".text")
        hits = []
        for i, model in enumerate(models):
            if (model["receiver"], model["count"]) in shape:
                edges = match(model, code, start, image, groups)
                if edges:
                    hits.append((i, edges))
        require(len(hits) < 2, "ambiguous layout")
        for i, edges in hits:
            rows.append(dict(start=start, end=end, model=i, sha256=digest(code), raw_equal=sum(
                a == b for a, b in zip(bytes.fromhex(models[i]["body"]), code)), edges=edges))
    require({r["model"] for r in rows} == set(range(len(models))), "unused model")
    return dict(target_sha256=SHA, candidates=len(candidates), models=models, records=rows)


def image_of(models):
    return b"".join(bytes.fromhex(m["body"]) for m in models)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        models = extract(args.builds[0])
        for build in args.builds[1:]:
            require(extract(build) == models, "object drift")
    else:
        models = json.loads(records.read_bytes())["models"]
    proof = replay(models)
    if args.write:
        require(len(args.builds) == 2 and args.builds[0].resolve() != args.builds[1].resolve(),
                "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(image_of(models))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image_of(models),
            "packet drift")
    rows = proof["records"]
    print(HERE.name, SHA, "builds", len(args.builds))
    print("candidates", proof["candidates"], "models", len(models), "matches", len(rows))
    print("bytes", sum(r["end"]-r["start"] for r in rows),
          "relocation", sum(4*len(models[r["model"]]["fields"]) for r in rows),
          "raw equal", sum(r["raw_equal"] for r in rows))
    shapes = Counter((models[r["model"]]["payload"], models[r["model"]]["receiver"],
                      r["end"]-r["start"]) for r in rows)
    for (payload, receiver, size), n in sorted(shapes.items()):
        print(payload, "receiver", receiver, "length", size, "matches", n)
