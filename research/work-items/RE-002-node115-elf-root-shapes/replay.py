"""RE-002 #3929. Compare option, array and field visitors and check every edge."""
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
# The u64 leaf identified by earlier #115 packets.
U64 = {"visit": 0x14199b0, "children": 0x14196d0}
SHAPES = ("Option", "Array", "One", "Pair", "Swap")


def role(name):
    """Role of a called function and the kind of leaf it belongs to."""
    for text, value in (("_Unwind_Resume", "resume"), ("5group", "group"),
                        ("drop_in_place", "drop")):
        if text in name:
            return value, None
    if m := re.fullmatch(r"(visit|children)_far", name):
        return m[1], "far"
    if "u64$u20$as$u20$root" in name:
        return ("visit" if "5visit" in name else "children"), "u64"
    m = re.search(r"Near\$LT.*\$GT\$\d+(visit|children)17h", name)
    require(m, "unexpected call " + name)
    return m[1], "near"


def constant(elf, reloc):
    """A static operand: leaf vtable, u64 value, or a one-item list of a u64."""
    symbols = elf.get_section_by_name(".symtab")

    def place(r):
        sym = symbols.get_symbol(r["r_info_sym"])
        return elf.get_section(sym["st_shndx"]), sym["st_value"] + r["r_addend"]

    section, base = place(reloc)
    base, data = base + 4, section.data()
    if section.name.startswith(".rodata"):
        return dict(value=struct.unpack_from("<Q", data, base)[0])
    require(section.name.startswith(".data.rel.ro"), "static section")
    rela = elf.get_section_by_name(".rela" + section.name)
    inner = {r["r_offset"]: r for r in rela.iter_relocations()} if rela else {}
    if section.data_size == 16:
        (item, at), (table, entry) = place(inner[base]), place(inner[base + 8])
        return dict(list=[struct.unpack_from("<Q", item.data(), at)[0],
                          *struct.unpack_from("<2Q", table.data(), entry + 8)])
    require(section.data_size == 40, "vtable size")
    return dict(leaf=list(struct.unpack_from("<2Q", data, base + 8)), name=(section.name, base))


def extract(directory):
    """Bodies, receiver layouts and typed edges of both payload builds."""
    out = []
    blocks = re.findall(r"roots! \{\n(.*?)\n\}", (HERE / "shapes.rs").read_text(encoding="utf-8"), re.S)
    for payload, block in zip(("large", "small"), blocks, strict=True):
        types = re.findall(r"root_(\d+), size_\1: (.+);", block)
        bodies, sizes = {}, {}
        for path in sorted((directory / payload / "objects").glob("*.o")):
            with path.open("rb") as stream:
                elf = ELFFile(stream)
                symbols = elf.get_section_by_name(".symtab")
                for sym in symbols.iter_symbols():
                    m = re.fullmatch(r"(root|size)_(\d+)", sym.name)
                    if not m or not isinstance(sym["st_shndx"], int):
                        continue
                    section = elf.get_section(sym["st_shndx"])
                    if m[1] == "size":
                        sizes[int(m[2])] = list(struct.unpack_from(
                            "<2Q", section.data(), sym["st_value"]))
                        continue
                    require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                            and sym["st_size"] == section.data_size, "STT_FUNC size")
                    fields, names = [], {}
                    rela = elf.get_section_by_name(".rela" + section.name)
                    for r in sorted(rela.iter_relocations(), key=lambda r: r["r_offset"]):
                        f = dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"])
                        if f["kind"] == PC32:
                            item = constant(elf, r)
                            if "leaf" in item:
                                name = item.pop("name")
                                item["leaf"].insert(0, names.setdefault(name, len(names)))
                            f.update(item)
                        else:
                            require(f["kind"] in (PLT32, GOTPCREL), "call kind")
                            ref = symbols.get_symbol(r["r_info_sym"])
                            name = ref.name or elf.get_section(ref["st_shndx"]).name
                            f["role"], leaf = role(name)
                            if leaf:
                                f["of"] = leaf
                        fields.append(f)
                    bodies[int(m[2])] = dict(body=section.data().hex(), fields=fields)
        require(set(bodies) == set(sizes) == set(range(len(types))), "visitor population")
        for n, (_, name) in enumerate(types):
            shape = "Array" if name[0] == "[" else name.split("<")[0]
            require(shape in SHAPES, "shape")
            out.append(dict(payload=payload, shape=shape, type=name, receiver=sizes[n], **bodies[n]))
    return out


class Target:
    def __init__(self):
        self.image = visitors.Image()
        proof = json.loads(GROUPS.read_bytes())
        require(proof["target_sha256"] == SHA, "helper target")
        models = proof["models"]
        self.helper, = {r["start"] for r in proof["records"]
                        if r["count"] == 2 and models[r["model"]]["payload"] == "large"}
        self.drop, = {e for r in proof["records"]
                      for f, e in zip(models[r["model"]]["fields"], r["edges"])
                      if f["role"] == "drop"}
        self.receivers = {}
        for row in json.loads(CONSTRUCTORS.read_bytes())["records"]:
            for _, _, size, align, visit in row["descriptors"]:
                self.receivers.setdefault(visit, set()).add((size, align, row["count"]))

    def u64(self, address):
        return struct.unpack("<Q", self.image.read(address, 8, ".rodata"))[0]


def match(model, code, start, target):
    """Resolved edges of one FDE, or None if an unmasked byte or a layout differs."""
    image = target.image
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
        edges.append(dest)
        if "value" in f:
            require(target.u64(dest) == f["value"], "static value")
        elif "list" in f:
            item, table = image.relative.get(dest), image.relative.get(dest + 8)
            require(item and table and target.u64(item) == f["list"][0]
                    and image.vtable(table) == f["list"][1:], "static list")
        elif "leaf" in f:
            ident, size, align = f["leaf"]
            if image.vtable(dest) != [size, align] or leaves.setdefault(ident, dest) != dest:
                return None
        elif f["role"] == "group":
            require(dest == target.helper, "two-child helper")
        elif f["role"] == "drop":
            require(dest == target.drop, "slot drop")
        elif f["role"] == "resume":
            require(image.read(dest, 2, ".plt") == b"\xff\x25", "unwind stub")
        else:
            require(dest in image.fdes, "leaf FDE")
            if f["of"] == "u64" and dest != U64[f["role"]]:
                return None
    return edges if len(set(leaves.values())) == len(leaves) else None


def replay(models):
    """Match every visitor of a paired constructor and drop unused rows."""
    target = Target()
    sizes = {}
    for i, m in enumerate(models):
        sizes.setdefault(len(m["body"])//2, []).append(i)
    rows, trials = [], 0
    for start, shapes in sorted(target.receivers.items()):
        end = target.image.fdes[start]
        code = target.image.read(start, end-start, ".text")
        hits = []
        for i in sizes.get(end-start, []):
            m = models[i]
            if (*m["receiver"], 1 if m["shape"] == "One" else 2) in shapes:
                trials += 1
                edges = match(m, code, start, target)
                if edges:
                    hits.append((i, edges))
        if hits:
            i, edges = hits[0]
            body = bytes.fromhex(models[i]["body"])
            rows.append(dict(start=start, end=end, model=i, sha256=digest(code), edges=edges,
                             raw_equal=sum(a == b for a, b in zip(body, code)), fits=len(hits)))
    used = sorted({r["model"] for r in rows})
    for r in rows:
        r["model"] = used.index(r["model"])
    return dict(target_sha256=SHA, visitors=len(target.receivers), trials=trials,
                models=[models[i] for i in used], records=rows), used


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
    proof, used = replay(compiled)
    models, rows = proof["models"], proof["records"]
    if args.write:
        require(len(args.builds) == 2 and args.builds[0].resolve() != args.builds[1].resolve(),
                "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(image_of(models))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image_of(models),
            "packet drift")
    print(HERE.name, SHA, "builds", len(args.builds))
    print("visitors", proof["visitors"], "trials", proof["trials"], "compiled", len(compiled),
          "used", len(models), "matches", len(rows))
    print("bytes", sum(r["end"]-r["start"] for r in rows),
          "relocation", sum(4*len(models[r["model"]]["fields"]) for r in rows),
          "raw equal", sum(r["raw_equal"] for r in rows),
          "ambiguous", sum(r["fits"] > 1 for r in rows))
    shapes = Counter((models[r["model"]]["shape"], models[r["model"]]["payload"]) for r in rows)
    for (shape, payload), n in sorted(shapes.items()):
        print(shape, payload, "matches", n)
