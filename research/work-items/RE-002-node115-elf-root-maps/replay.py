"""RE-002 #3929. Compare two-representation map visitors and check every relocated edge."""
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

PC32, PLT32, GOTPCREL = 2, 4, 9
RECEIVER = [32, 8]
CHILDREN = 3
# Allocator and unwinder entries identified by earlier #115 packets.
IMPORTS = {"malloc": 0x6355830, "sdallocx": 0x635de30, "handle_error": 0x141e264,
           "grow_one": 0x43bbbf0}


def extract(directory):
    """Visitor bodies with named edges, and the compiled B-tree step each one calls."""
    functions, maps = {}, {}
    for path in sorted((directory / "objects").glob("*.o")):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or sym["st_shndx"] == "SHN_UNDEF":
                    continue
                section = elf.get_section(sym["st_shndx"])
                rela = elf.get_section_by_name(".rela" + section.name)
                fields = []
                for r in rela.iter_relocations() if rela else []:
                    ref = symbols.get_symbol(r["r_info_sym"])
                    field = dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"])
                    name = ref.name
                    if ref["st_info"]["type"] == "STT_SECTION":
                        home = elf.get_section(ref["st_shndx"])
                        name = home.name.removeprefix(".text.")
                        if home.name.startswith(".data.rel.ro"):
                            base = ref["st_value"] + r["r_addend"] + 4
                            field["vtable"] = list(struct.unpack_from("<2Q", home.data(), base + 8))
                    field["name"] = name
                    fields.append(field)
                require(sym["st_value"] == 0 and sym["st_size"] == section.data_size, "STT_FUNC size")
                functions[sym.name] = dict(body=section.data(),
                                           fields=sorted(fields, key=lambda f: f["offset"]))
    for name, function in functions.items():
        m = re.fullmatch(r"map_(\d+)", name)
        if not m:
            continue
        vtables, fields, step = {}, [], None
        for f in function["fields"]:
            edge = {k: f[k] for k in ("offset", "kind", "addend")}
            if "vtable" in f:
                require(f["kind"] == PC32, "vtable edge")
                edge["leaf"] = [vtables.setdefault(f["name"], len(vtables)), *f["vtable"]]
            elif "tree_next" in f["name"]:
                require(f["kind"] == PLT32, "step edge")
                (jump,) = functions[f["name"]]["fields"]
                step, edge["role"] = functions[jump["name"]], "step"
            elif "4maps5group" in f["name"]:
                require(f["kind"] == PLT32, "group edge")
                edge["role"] = "group"
            elif f["name"] == "_Unwind_Resume":
                edge["role"] = "resume"
            else:
                require(f["kind"] == GOTPCREL, "import edge")
                edge["role"], = [k for k in IMPORTS if k in f["name"] and
                                 (k in ("handle_error", "grow_one") or k == f["name"])]
            fields.append(edge)
        maps[int(m[1])] = dict(body=function["body"].hex(), fields=fields, node=node(step["body"]))
    require(set(maps) == set(range(len(maps))) and maps, "map population")
    return [maps[n] for n in sorted(maps)]


def node(code):
    """Displacements of the 16-bit parent index and length loads of a B-tree node."""
    found = set()
    for m in re.finditer(rb"(?=\x0f\xb7(.{5}))", code, re.S):
        mod, rm = m[1][0] >> 6, m[1][0] & 7
        if rm != 4 and mod in (1, 2):
            found.add(m[1][1] if mod == 1 else struct.unpack_from("<I", m[1], 1)[0])
    offsets = sorted(found)
    require(len(offsets) == 2 and offsets[1] == offsets[0] + 2, "node header")
    return offsets


def same(body, fields, code):
    covered = {f["offset"]+i for f in fields for i in range(4)}
    return len(body) == len(code) and all(
        a == b for i, (a, b) in enumerate(zip(body, code)) if i not in covered)


def match(model, code, start, image):
    """Resolved edges of one FDE, or None if an unmasked byte or a layout differs."""
    if not same(bytes.fromhex(model["body"]), model["fields"], code):
        return None
    edges, leaves = [], {}
    for f in model["fields"]:
        value, = struct.unpack_from("<i", code, f["offset"])
        dest = start + f["offset"] + value - f["addend"]
        if f["kind"] == GOTPCREL:
            dest = image.relative.get(dest)
        edges.append(dest)
        if "leaf" in f:
            ident, size, align = f["leaf"]
            if image.vtable(dest) != [size, align] or leaves.setdefault(ident, dest) != dest:
                return None
            continue
        role = f["role"]
        if role == "step":
            end = image.fdes.get(dest)
            require(end, "step FDE")
            if node(image.read(dest, end-dest, ".text")) != model["node"]:
                return None
        elif role == "group":
            require(dest in image.fdes and b"\x48\x83\x7f\x10" + bytes([CHILDREN])
                    in image.read(dest, 64, ".text"), "group child count")
        elif role == "resume":
            stub = image.read(dest, 6, ".plt")
            require(stub[:2] == b"\xff\x25", "unwind stub")
        else:
            require(dest == IMPORTS[role], role)
    if len(set(leaves.values())) != len(leaves):
        return None
    return edges


def population():
    rows = {}
    for row in json.loads(CONSTRUCTORS.read_bytes())["records"]:
        for _, _, size, align, visit in row["descriptors"]:
            if row["count"] == CHILDREN and [size, align] == RECEIVER:
                rows[visit] = rows.get(visit, 0) + 1
    return rows


def replay(models):
    image = visitors.Image()
    candidates = population()
    rows = []
    for start in sorted(candidates):
        end = image.fdes[start]
        code = image.read(start, end-start, ".text")
        hits = []
        for i, model in enumerate(models):
            edges = match(model, code, start, image)
            if edges:
                hits.append((i, edges))
        require(len(hits) < 2, "ambiguous layout")
        if hits:
            (i, edges), = hits
            body = bytes.fromhex(models[i]["body"])
            rows.append(dict(start=start, end=end, model=i, sha256=digest(code),
                             raw_equal=sum(a == b for a, b in zip(body, code)), edges=edges))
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

    def dests(role):
        return {e for r in rows for f, e in zip(models[r["model"]]["fields"], r["edges"])
                if f.get("role") == role}

    print(HERE.name, SHA, "builds", len(args.builds))
    print("candidates", proof["candidates"], "models", len(models), "matches", len(rows))
    print("bytes", sum(r["end"]-r["start"] for r in rows),
          "relocation", sum(4*len(models[r["model"]]["fields"]) for r in rows),
          "raw equal", sum(r["raw_equal"] for r in rows))
    print("B-tree steps", len(dests("step")), "group functions", len(dests("group")),
          "resume stubs", len(dests("resume")))
    print("lengths", sorted(Counter(r["end"]-r["start"] for r in rows).items()))
