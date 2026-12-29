"""RE-002 #3929. Compare enum visitors and their slot helpers and check every edge."""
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
# Leaf of u64 and imports identified by earlier #115 packets.
KNOWN = {"u64 visit": 0x14199b0, "u64 children": 0x14196d0, "malloc": 0x6355830,
         "alloc error": 0x141e264}
ROLES = (
    (r"_Unwind_Resume", "resume"), (r"malloc", "malloc"),
    (r".*alloc.*handle_error.*", "alloc error"), (r".*drop_(in_place|glue).*", "drop"),
    (r"visit_far", "far visit"), (r"children_far", "far children"),
    (r"_RI.*10visit_here.*", "near visit"), (r"_RI.*13children_here.*", "near children"),
    (r"_RNv.*4root5blank", "far blank"),
)


def role(name):
    """Role of a called function; helpers carry their child count."""
    name = name.removeprefix(".text.").removeprefix("unlikely.")
    if m := re.fullmatch(r"_RINv.*?(5group|6fields)Kj([0-9a-f]+)_.*", name):
        return m[1][1:] + " " + str(int(m[2], 16))
    if m := re.fullmatch(r"_RNvX.*_4root(y|NtB\w_\d+(?:Blank)?Word)NtB\w_5Visit(5visit|8children)", name):
        return ("u64 " if m[1] == "y" else "far ") + m[2][1:]
    for pattern, value in ROLES:
        if re.fullmatch(pattern, name):
            return value
    raise ValueError("unexpected call " + name)


def constant(elf, home, reloc):
    """A static operand: switch table, leaf vtable, or the length of an array."""
    symbols = elf.get_section_by_name(".symtab")
    sym = symbols.get_symbol(reloc["r_info_sym"])
    section, base = elf.get_section(sym["st_shndx"]), sym["st_value"] + reloc["r_addend"] + 4
    rela = elf.get_section_by_name(".rela" + section.name)
    inner = {r["r_offset"]: r for r in rela.iter_relocations()} if rela else {}
    if section.name.startswith(".rodata"):
        table = []
        while r := inner.get(base + 4*len(table)):
            ref = symbols.get_symbol(r["r_info_sym"])
            if elf.get_section(ref["st_shndx"]).name != home:
                break
            require(r["r_info_type"] == PC32, "switch relocation")
            table.append(ref["st_value"] + r["r_addend"] - 4*len(table))
        require(table, "switch table")
        return dict(table=table)
    require(section.name.startswith(".data.rel.ro"), "static section")
    ref = symbols.get_symbol(inner[base + 24]["r_info_sym"])
    name = ref.name or elf.get_section(ref["st_shndx"]).name
    leaf = list(struct.unpack_from("<2Q", section.data(), base + 8))
    if re.search(r"4rooty.*5visit$", name):
        return dict(leaf=["u64", *leaf])
    return dict(leaf=[0, *leaf], name=(section.name, base))


def extract(directory):
    """Bodies, receiver layouts and typed edges of both payload builds."""
    out = []
    for payload in ("large", "small", "constructors"):
        bodies, sizes, helpers, creators = {}, {}, {}, {}
        for path in sorted((directory / payload / "objects").glob("*.o")):
            with path.open("rb") as stream:
                elf = ELFFile(stream)
                symbols = elf.get_section_by_name(".symtab")
                for sym in symbols.iter_symbols():
                    if not isinstance(sym["st_shndx"], int):
                        continue
                    section = elf.get_section(sym["st_shndx"])
                    if m := re.fullmatch(r"size_(\w+)", sym.name):
                        sizes[m[1]] = list(struct.unpack_from(
                            "<3Q", section.data(), sym["st_value"]))
                        continue
                    if sym["st_info"]["type"] != "STT_FUNC":
                        continue
                    m = re.fullmatch(r"root_(\w+)", sym.name)
                    helper = re.fullmatch(r"_RINv.*?6fieldsKj([0-9a-f]+)_.*", sym.name)
                    create = re.fullmatch(r"create_(\d+)", sym.name)
                    if not (m and payload != "constructors") and not (helper and payload == "large" or
                                      create and payload == "constructors"):
                        continue
                    require(sym["st_value"] == 0 and sym["st_size"] == section.data_size,
                            "STT_FUNC size")
                    fields, names = [], {}
                    rela = elf.get_section_by_name(".rela" + section.name)
                    for r in sorted(rela.iter_relocations(), key=lambda r: r["r_offset"]):
                        f = dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"])
                        if f["kind"] == PC32:
                            item = constant(elf, section.name, r)
                            if "name" in item:
                                item["leaf"][0] = names.setdefault(item.pop("name"), len(names))
                            f.update(item)
                        else:
                            require(f["kind"] in (PLT32, GOTPCREL), "call kind")
                            ref = symbols.get_symbol(r["r_info_sym"])
                            f["role"] = role(ref.name or elf.get_section(ref["st_shndx"]).name)
                        fields.append(f)
                    item = dict(body=section.data().hex(), fields=fields)
                    if m:
                        bodies[m[1]] = item
                    elif create:
                        creators[int(create[1])] = item
                    else:
                        helpers[int(helper[1], 16)] = item
        if payload == "constructors":
            bodies = sizes = {}
        require(set(bodies) == set(sizes), "visitor population")
        out += [dict(payload=payload, type=n, receiver=sizes[n], **bodies[n]) for n in bodies]
        out += [dict(payload=payload, type="fields", count=n, **helpers[n]) for n in sorted(helpers)]
        out += [dict(payload=payload, type="create", count=n, **creators[n])
                for n in sorted(creators)]
    return out


class Image(visitors.Image):
    def read(self, address, size, name=None):
        """As the base method, without copying the rest of the file."""
        for s in self.sections:
            if s["address"] <= address and address + size <= s["address"] + s["size"]:
                require(name in (None, s["name"]), "section")
                at = s["offset"] + address - s["address"]
                return self.data[at:at+size]
        raise ValueError("unmapped address")


class Target:
    def __init__(self):
        self.image = Image()
        proof = json.loads(GROUPS.read_bytes())
        require(proof["target_sha256"] == SHA, "helper target")
        models = proof["models"]
        self.groups = {}
        for r in proof["records"]:
            self.groups.setdefault(f"group {r['count']}", set()).add(
                (models[r["model"]]["payload"], r["start"]))
        self.drop, = {e for r in proof["records"]
                      for f, e in zip(models[r["model"]]["fields"], r["edges"])
                      if f["role"] == "drop"}
        self.receivers = {}
        for row in json.loads(CONSTRUCTORS.read_bytes())["records"]:
            for _, _, size, align, visit in row["descriptors"]:
                self.receivers.setdefault(visit, set()).add((size, align, row["count"]))
        self.fields = {}

    def pair(self, start, count):
        """Add the descriptors that name one constructor."""
        relative, found = self.image.relative, 0
        table, = [s for s in self.image.sections if s["name"] == ".data.rel.ro"]
        for p, value in relative.items():
            # The GOT holds the same address for callers in other crates.
            if value == start and 0 <= p - table["address"] < table["size"]:
                visit = relative.get(p - 8)
                require(visit in self.image.fdes, "visitor slot")
                self.receivers.setdefault(visit, set()).add((*self.image.vtable(p - 32), count))
                found += 1
        require(found, "constructor descriptor")


def match(model, code, start, target):
    """Resolved edges of one FDE, or None if an unmasked byte or a leaf differs."""
    image = target.image
    body = bytes.fromhex(model["body"])
    covered = {f["offset"]+i for f in model["fields"] for i in range(4)}
    if len(body) != len(code) or any(
            a != b for i, (a, b) in enumerate(zip(body, code)) if i not in covered):
        return None
    edges, leaves, called = [], {}, {}
    for f in model["fields"]:
        value, = struct.unpack_from("<i", code, f["offset"])
        dest = start + f["offset"] + value - f["addend"]
        if f["kind"] == GOTPCREL:
            dest = image.relative.get(dest)
        edges.append(dest)
        if "table" in f:
            n = len(f["table"])
            words = struct.unpack(f"<{n}i", image.read(dest, 4*n, ".rodata"))
            require([dest + w - start for w in words] == f["table"], "switch table")
        elif "leaf" in f:
            ident, size, align = f["leaf"]
            if image.vtable(dest) != [size, align]:
                return None
            methods = [image.relative[dest + i] for i in (24, 32)]
            if ident == "u64":
                if methods != [KNOWN["u64 visit"], KNOWN["u64 children"]]:
                    return None
            elif leaves.setdefault(ident, dest) != dest:
                return None
        elif f["role"] in KNOWN:
            if dest != KNOWN[f["role"]]:
                return None
        elif f["role"].startswith("fields"):
            require(dest in image.fdes and
                    target.fields.setdefault(f["role"], dest) == dest, "slot helper")
        elif f["role"].startswith("group"):
            require((model["payload"], dest) in target.groups[f["role"]], "group helper")
        elif f["role"] == "drop":
            require(dest == target.drop, "slot drop")
        elif f["role"] == "resume":
            require(image.read(dest, 2, ".plt") == b"\xff\x25", "unwind stub")
        else:
            require(dest in image.fdes, "leaf FDE")
    return edges if len(set(leaves.values())) == len(leaves) else None


def replay(models):
    """Match every visitor of a paired constructor, then the helpers they call."""
    target = Target()
    sizes = {}
    for i, m in enumerate(models):
        if "receiver" in m:
            sizes.setdefault(len(m["body"])//2, []).append(i)
    rows, trials, paired = [], 0, len(target.receivers)

    def row(start, end, code, i, edges, fits):
        body = bytes.fromhex(models[i]["body"])
        rows.append(dict(start=start, end=end, model=i, sha256=digest(code), edges=edges,
                         raw_equal=sum(a == b for a, b in zip(body, code)), fits=fits))

    for i, m in enumerate(models):
        for start, end in target.image.fdes.items() if m["type"] == "create" else ():
            if end - start == len(m["body"])//2:
                code = target.image.read(start, end-start)
                if edges := match(m, code, start, target):
                    target.pair(start, m["count"])
                    row(start, end, code, i, edges, 1)
    for start, shapes in sorted(target.receivers.items()):
        end = target.image.fdes[start]
        code = target.image.read(start, end-start, ".text")
        hits = []
        for i in sizes.get(end-start, []):
            if tuple(models[i]["receiver"]) in shapes:
                trials += 1
                edges = match(models[i], code, start, target)
                if edges:
                    hits.append((i, edges))
        if hits:
            row(start, end, code, *hits[0], len(hits))
    helpers = {f"fields {m['count']}": i for i, m in enumerate(models) if m["type"] == "fields"}
    for name, start in sorted(target.fields.items(), key=lambda x: x[1]):
        end, i = target.image.fdes[start], helpers[name]
        code = target.image.read(start, end-start, ".text")
        edges = match(models[i], code, start, target)
        require(edges, "slot helper body")
        row(start, end, code, i, edges, 1)
    used = sorted({r["model"] for r in rows})
    for r in rows:
        r["model"] = used.index(r["model"])
    return dict(target_sha256=SHA, visitors=paired, paired=len(target.receivers)-paired, trials=trials,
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
    print("visitors", proof["visitors"], "plus", proof["paired"], "trials", proof["trials"], "compiled", len(compiled),
          "used", len(models), "matches", len(rows),
          "unused", " ".join(m["type"] for i, m in enumerate(compiled) if i not in used) or "none")
    print("bytes", sum(r["end"]-r["start"] for r in rows),
          "relocation", sum(4*len(models[r["model"]]["fields"]) for r in rows),
          "raw equal", sum(r["raw_equal"] for r in rows),
          "ambiguous", sum(r["fits"] > 1 for r in rows))
    kinds = {}
    for r in rows:
        m = models[r["model"]]
        key = (m["payload"], m["type"] if "count" in m else "visitor")
        kinds.setdefault(key, []).append(r["end"]-r["start"])
    for (payload, kind), n in sorted(kinds.items()):
        print(payload, kind, len(n), "bytes", sum(n))
    print("switch entries", sum(len(f.get("table", ())) for r in rows
                                for f in models[r["model"]]["fields"]))
