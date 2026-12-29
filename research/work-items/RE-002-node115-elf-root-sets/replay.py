"""RE-002 #3929. Compare ordered-set and deque visitors and check every edge."""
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
    "root_lists", HERE.parent / "RE-002-node115-elf-root-lists/replay.py")
lists = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lists)
visitors, require, digest, SHA = lists.visitors, lists.require, lists.digest, lists.SHA

PC32, PLT32, GOTPCREL = lists.PC32, lists.PLT32, lists.GOTPCREL
# core::option::unwrap_failed was identified by RE-009-i3923-state-restore-height-verify.
IMPORTS = {**lists.IMPORTS, "unwrap_failed": 0x1680c10}
CONTAINERS = {24: "set", 32: "deque"}
CHILDREN = 2


def role(name):
    return "unwrap_failed" if name.endswith("6option13unwrap_failed") else lists.role(name)


class Objects:
    """Function and static definitions of one build, joined by symbol name."""

    def __init__(self, directory):
        self.elves = [ELFFile((directory / name).open("rb"))
                      for name in sorted(p.name for p in directory.glob("*.o"))]
        self.defined = {}
        for elf in self.elves:
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym.name and isinstance(sym["st_shndx"], int):
                    self.defined[sym.name] = (elf, sym)

    def close(self):
        for elf in self.elves:
            elf.stream.close()

    def target(self, elf, reloc):
        """Defining object, section and symbol of a relocation, without the addend."""
        sym = elf.get_section_by_name(".symtab").get_symbol(reloc["r_info_sym"])
        if not isinstance(sym["st_shndx"], int):
            if sym.name not in self.defined:
                return None, None, sym
            elf, sym = self.defined[sym.name]
        return elf, elf.get_section(sym["st_shndx"]), sym

    def relocations(self, elf, section):
        rela = elf.get_section_by_name(".rela" + section.name)
        return sorted(rela.iter_relocations() if rela else [], key=lambda r: r["r_offset"])

    def location(self, elf, section, base):
        """Path, line and column of a panic location record."""
        pointer, = [r for r in self.relocations(elf, section) if r["r_offset"] == base]
        _, text, sym = self.target(elf, pointer)
        size, line, column = struct.unpack_from("<QII", section.data(), base + 8)
        start = sym["st_value"] + pointer["r_addend"]
        return [text.data()[start:start+size].decode(), line, column]


def extract_build(directory, payload):
    """Visitor bodies, receiver sizes and named edges."""
    objects, bodies, sizes = Objects(directory), {}, {}
    for name, (elf, sym) in objects.defined.items():
        m = re.fullmatch(r"(root|size)_(\d+)", name)
        if not m:
            continue
        section = elf.get_section(sym["st_shndx"])
        if m[1] == "size":
            sizes[int(m[2])], = struct.unpack_from("<Q", section.data(), sym["st_value"])
            continue
        require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                and sym["st_size"] == section.data_size, "STT_FUNC size")
        names, fields = {}, []
        for r in objects.relocations(elf, section):
            home, where, ref = objects.target(elf, r)
            f = dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"])
            if f["kind"] == GOTPCREL:
                f["role"] = role(ref.name)
            elif f["kind"] == PC32:
                require(where.name.startswith(".data.rel.ro"), "static section")
                base = ref["st_value"] + r["r_addend"] + 4
                if where.data_size == 24:
                    f["location"] = objects.location(home, where, base)
                else:
                    require(where.data_size == 40, "vtable size")
                    f["leaf"] = [names.setdefault((where.name, base), len(names)),
                                 *struct.unpack_from("<2Q", where.data(), base + 8)]
            else:
                require(f["kind"] == PLT32, "call edge")
                group = where is not None and "5group" in where.name
                require(group or ref.name == "_Unwind_Resume", "call name")
                f["role"] = "group" if group else "resume"
            fields.append(f)
        bodies[int(m[2])] = dict(payload=payload, body=section.data().hex(), fields=fields)
    objects.close()
    require(bodies and set(bodies) == set(sizes) == set(range(len(bodies))), "visitor population")
    return [dict(receiver=sizes[n], **bodies[n]) for n in sorted(bodies)]


def extract(directory):
    """Sets from the three-unit builds, deques from the one-unit builds."""
    out = []
    for payload in ("large", "small"):
        for units, container in ((3, "set"), (1, "deque")):
            out += [dict(units=units, **m)
                    for m in extract_build(directory / f"{payload}-{units}/objects", payload)
                    if CONTAINERS[m["receiver"]] == container]
    return out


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
        elif "location" in f:
            size, line, column = struct.unpack("<QII", image.read(dest, 24, ".data.rel.ro")[8:])
            text = image.relative.get(dest)
            require(text is not None and [line, column] == f["location"][1:]
                    and size == len(f["location"][0])
                    and image.read(text, size, ".rodata").decode() == f["location"][0],
                    "panic location")
        elif "leaf" in f:
            ident, size, align = f["leaf"]
            if image.vtable(dest) != [size, align] or leaves.setdefault(ident, dest) != dest:
                return None
        elif f["role"] == "group":
            require(groups.get(dest) == (model["payload"], CHILDREN), "group child count")
        else:
            require(image.read(dest, 2, ".plt") == b"\xff\x25", "unwind stub")
        edges.append(dest)
    return edges if len(set(leaves.values())) == len(leaves) else None


def replay(models):
    """Match all candidates. Returns the proof with unused layouts dropped."""
    image, groups = visitors.Image(), lists.helpers()
    candidates = {v for v, shapes in lists.population().items()
                  if shapes & {(size, CHILDREN) for size in CONTAINERS}}
    rows = []
    for start in sorted(candidates):
        end = image.fdes[start]
        code = image.read(start, end-start, ".text")
        hits = []
        for i, model in enumerate(models):
            edges = match(model, code, start, image, groups)
            if edges:
                hits.append((i, edges))
        require(len(hits) < 2, "ambiguous layout")
        for i, edges in hits:
            require((models[i]["receiver"], CHILDREN) in lists.population()[start], "receiver size")
            rows.append(dict(start=start, end=end, model=i, sha256=digest(code), raw_equal=sum(
                a == b for a, b in zip(bytes.fromhex(models[i]["body"]), code)), edges=edges))
    used = sorted({r["model"] for r in rows})
    for r in rows:
        r["model"] = used.index(r["model"])
    return dict(target_sha256=SHA, candidates=len(candidates),
                models=[models[i] for i in used], records=rows)


def image_of(models):
    return b"".join(bytes.fromhex(m["body"]) for m in models)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        compiled = extract(args.builds[0])
        for build in args.builds[1:]:
            require(extract(build) == compiled, "object drift")
    else:
        compiled = json.loads(records.read_bytes())["models"]
    proof = replay(compiled)
    models, rows = proof["models"], proof["records"]
    if args.write:
        require(len(args.builds) == 2 and args.builds[0].resolve() != args.builds[1].resolve(),
                "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(image_of(models))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image_of(models),
            "packet drift")
    print(HERE.name, SHA, "builds", len(args.builds))
    print("candidates", proof["candidates"], "compiled layouts", len(compiled),
          "used", len(models), "matches", len(rows))
    print("bytes", sum(r["end"]-r["start"] for r in rows),
          "relocation", sum(4*len(models[r["model"]]["fields"]) for r in rows),
          "raw equal", sum(r["raw_equal"] for r in rows))
    shapes = Counter((CONTAINERS[models[r["model"]]["receiver"]], models[r["model"]]["payload"],
                      r["end"]-r["start"]) for r in rows)
    for (container, payload, size), n in sorted(shapes.items()):
        print(container, payload, "length", size, "matches", n)
