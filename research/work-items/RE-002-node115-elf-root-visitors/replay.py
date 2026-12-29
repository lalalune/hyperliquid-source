"""RE-002 #3929. Compare field visitors and their leaf layouts with RELRO descriptors."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import argparse
import json
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CONSTRUCTORS = ROOT / "research/work-items/RE-002-node115-elf-root-constructors/records.json"
PC32, PLT32 = 2, 4


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(b):
    return sha256(b).hexdigest()


def extract(path):
    """Compiled bodies, fields, and the size/align words of the vtables they name."""
    source = (HERE / "visitors.rs").read_text(encoding="utf-8")
    layouts = {int(n): (int(size), int(align)) for n, size, align in
               re.findall(r"^row!\(visit_(\d+), (\d+), align\((\d+)\)", source, re.M)}
    out = {}
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".symtab")
        for sym in symbols.iter_symbols():
            m = re.fullmatch(r"visit_(\d+)", sym.name)
            if not m:
                continue
            section = elf.get_section(sym["st_shndx"])
            require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                    and sym["st_size"] == section.data_size, "STT_FUNC size")
            fields = []
            for r in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                ref = symbols.get_symbol(r["r_info_sym"])
                home = elf.get_section(ref["st_shndx"])
                field = dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"])
                if field["kind"] == PC32:
                    base = ref["st_value"] + r["r_addend"] + 4
                    require(home.name.startswith(".data.rel.ro"), "vtable section")
                    field["vtable"] = [home.name, *struct.unpack_from("<2Q", home.data(), base + 8)]
                else:
                    require(field["kind"] == PLT32 and "visitors5group" in home.name, "group edge")
                fields.append(field)
            fields.sort(key=lambda f: f["offset"])
            names = {}
            for f in fields:
                if "vtable" in f:
                    f["vtable"][0] = names.setdefault(f["vtable"][0], len(names))
            n = int(m[1])
            out[n] = dict(size=layouts[n][0], align=layouts[n][1],
                          body=section.data().hex(), fields=fields)
    require(set(out) == set(layouts) == set(range(len(layouts))), "visitor population")
    return [out[n] for n in sorted(out)]


class Image:
    def __init__(self):
        data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        require(digest(data) == SHA, "artifact digest")
        self.sections = [s for s in sections(data) if s["address"] and s["type"] != 8]
        self.data = data
        self.fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
        rela, = [s for s in self.sections if s["name"] == ".rela.dyn"]
        rows = list(struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"]+rela["size"]]))
        self.moved = {p for p, _, _ in rows}
        self.relative = {p: v for p, k, v in rows if k == 8}

    def read(self, address, size, name=None):
        for s in self.sections:
            if s["address"] <= address and address + size <= s["address"] + s["size"]:
                require(name in (None, s["name"]), "section")
                return self.data[s["offset"]+address-s["address"]:][:size]
        raise ValueError("unmapped address")

    def vtable(self, p):
        """Size and alignment of a leaf descriptor with two in-image methods."""
        drop, size, align, visit, create = struct.unpack("<5Q", self.read(p, 40, ".data.rel.ro"))
        require(drop == visit == create == 0 and not {p+8, p+16} & self.moved, "descriptor words")
        require(p not in self.moved or self.relative.get(p) in self.fdes, "drop pointer")
        require(all(self.relative.get(p+i) in self.fdes for i in (24, 32)), "method pair")
        return [size, align]


def match(model, code, start, receivers, image, count):
    """Edges of one FDE, or None if any byte outside the fields differs."""
    body = bytes.fromhex(model["body"])
    covered = {f["offset"]+i for f in model["fields"] for i in range(4)}
    if len(body) != len(code) or any(
            a != b for i, (a, b) in enumerate(zip(body, code)) if i not in covered):
        return None
    names, edges = {}, []
    for f in model["fields"]:
        value, = struct.unpack_from("<i", code, f["offset"])
        dest = start + f["offset"] + value - f["addend"]
        edges.append(dest)
        if f["kind"] == PLT32:
            require(dest in image.fdes, "group FDE")
            # cmp qword ptr [rdi+0x10], N rejects any other child count.
            check = b"\x48\x83\x7f\x10" + bytes([count])
            require(check in image.read(dest, 64, ".text"), "group child count")
        else:
            ident, size, align = f["vtable"]
            if image.vtable(dest) != [size, align]:
                return None
            if names.setdefault(ident, dest) != dest:
                return None
    if len(set(names.values())) != len(names):
        return None
    if any(r != [model["size"], model["align"]] for r in receivers):
        return None
    return edges


def replay(models):
    image = Image()
    visitors = {}
    for row in json.loads(CONSTRUCTORS.read_bytes())["records"]:
        for _, _, size, align, visit in row["descriptors"]:
            count, receivers = visitors.setdefault(visit, (row["count"], []))
            require(count == row["count"], "one child count per visitor")
            receivers.append([size, align])
    sizes = {}
    for i, m in enumerate(models):
        sizes.setdefault(len(m["body"])//2, []).append(i)
    rows, trials = [], 0
    for start, (count, receivers) in sorted(visitors.items()):
        end = image.fdes[start]
        code = image.read(start, end-start, ".text")
        hits = []
        for i in sizes.get(end-start, []):
            trials += 1
            edges = match(models[i], code, start, receivers, image, count)
            if edges:
                hits.append((i, edges))
        require(len(hits) < 2, "ambiguous layout")
        if hits:
            (i, edges), = hits
            body = bytes.fromhex(models[i]["body"])
            rows.append(dict(start=start, end=end, model=i, count=count,
                             sha256=digest(code), raw_equal=sum(a == b for a, b in zip(body, code)),
                             edges=edges))
    require({r["model"] for r in rows} == set(range(len(models))), "unused model")
    return dict(target_sha256=SHA, visitors=len(visitors), trials=trials, models=models, records=rows)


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
    size = sum(r["end"]-r["start"] for r in rows)
    fields = sum(4*len(models[r["model"]]["fields"]) for r in rows)
    print(HERE.name, SHA, "builds", len(args.builds))
    print("visitors", proof["visitors"], "models", len(models), "trials", proof["trials"])
    print("matches", len(rows), "bytes", size, "relocation", fields,
          "raw equal", sum(r["raw_equal"] for r in rows))
    print("leaf edges", sum(len(r["edges"])-1 for r in rows),
          "leaf descriptors", len({e for r in rows for e in r["edges"][:-1]}),
          "group functions", len({r["edges"][-1] for r in rows}))
    print("slots", sorted(Counter(r["count"] for r in rows).items()))
