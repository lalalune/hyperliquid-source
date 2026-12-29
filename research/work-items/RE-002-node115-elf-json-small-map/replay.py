"""RE-002 #3929. Follow the JSON map readers of #115 from their visitor vtables."""
from collections import Counter, defaultdict
from pathlib import Path
import argparse
import importlib.util
import json
import re
import struct
import subprocess

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "root_visitors", HERE.parent / "RE-002-node115-elf-root-visitors/replay.py")
visitors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitors)
require, digest, SHA = visitors.require, visitors.digest, visitors.SHA

PC32, PLT32, GOTPCREL = 2, 4, 9
ROOT = "SmallMap::deserialize"
# Functions of the map itself. Everything else that is reached is support code.
OWN = (ROOT, "MapVisitor::visit_seq", "MapVisitor::visit_map", "MapVisitor::fmt", "build",
       "drop Result<SmallMap>", "VecDeque::drop", "drop VecDeque", "BTreeMap::from_iter")


def demangle(names):
    """Paths without crate hashes."""
    names = sorted(names)
    plain = "\n".join(re.sub(r"\.llvm\.\d+$", "", n) for n in names) + "\n"
    out = subprocess.run(["c++filt"], input=plain, capture_output=True, text=True, check=True)
    return dict(zip(names, (re.sub(r"\[[0-9a-f]{12,16}\]", "", x) for x in out.stdout.split("\n"))))


def outer(text):
    """Text outside angle brackets."""
    out, depth = "", 0
    for i, c in enumerate(text):
        if c == "<":
            depth += 1
        elif c == ">" and text[i-1:i] != "-":
            depth -= 1
        elif not depth:
            out += c
    return re.sub("(::)+", "::", out).strip(":")


def base(text):
    return re.sub(r"\b(?:\w+::)+(?=\w)", "", text)


def role(name):
    """Function name without type parameters; drop glue keeps the outer types."""
    if re.fullmatch(r"m_\d+", name):
        return ROOT
    if m := re.fullmatch(r"core::ptr::drop_in_place::<(.*)>", name):
        t = base(m[1])
        if t.startswith("Result<"):
            return "drop Result<" + ("pair" if t[7] == "(" else re.match(r"\w*", t[7:])[0]) + ">"
        if t.startswith("Vec<("):
            return "drop Vec<pair>"
        return "drop " + ("pair" if t[0] == "(" else "slice" if t[0] == "[" else outer(t))
    if name.startswith("<"):
        depth = 0
        for end, c in enumerate(name):
            depth += (c == "<") - (c == ">" and name[end-1] != "-")
            if not depth:
                break
        head = name[1:end].split(" as ")[0]
        head = "Deserializer" if head.startswith("&") else outer(base(head))
        return head + "::" + outer(name[end+1:])
    return outer(base(name))


class Objects:
    """Functions and constants of the ThinLTO objects of one build."""

    def __init__(self, directory):
        self.files, self.globals, names = [], {}, set()
        for path in sorted(directory.glob("*.o")):
            elf = ELFFile(path.open("rb"))
            symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
            relocs = {}
            for s in elf.iter_sections():
                if s["sh_type"] == "SHT_RELA":
                    relocs[s["sh_info"]] = {r["r_offset"]: r for r in s.iter_relocations()}
            f = dict(elf=elf, symbols=symbols, relocs=relocs, data={})
            self.files.append(f)
            for s in symbols:
                names.add(self.name(f, s))
                if isinstance(s["st_shndx"], int) and s["st_info"]["bind"] != "STB_LOCAL":
                    self.globals[s.name] = f, s
        self.names = demangle(names)

    @staticmethod
    def name(f, s):
        if not s.name and isinstance(s["st_shndx"], int):
            return re.sub(r"^\.text\.(unlikely\.)?", "", f["elf"].get_section(s["st_shndx"]).name)
        return s.name

    def role(self, f, s):
        return role(self.names[self.name(f, s)])

    def data(self, f, n):
        if n not in f["data"]:
            f["data"][n] = f["elf"].get_section(n).data()
        return f["data"][n]

    def constant(self, f, s, addend, home):
        """Expected contents of a constant that code refers to."""
        if s["st_shndx"] == "SHN_UNDEF":
            f, s = self.globals[s.name]
        n = s["st_shndx"]
        section, data, inner = f["elf"].get_section(n), self.data(f, n), f["relocs"].get(n, {})
        at = s["st_value"] + addend + 4
        if section.name.startswith(".rodata"):
            if at not in inner:
                size = s["st_size"] or len(data) - at
                return dict(bytes=data[at:at+size].hex())
            table = []
            while r := inner.get(at + 4*len(table)):
                ref = f["symbols"][r["r_info_sym"]]
                if ref["st_shndx"] != home:
                    break
                require(r["r_info_type"] == PC32, "switch relocation")
                table.append(ref["st_value"] + r["r_addend"] - 4*len(table))
            require(table, "switch table")
            return dict(table=table)
        require(section.name.startswith(".data.rel.ro"), "constant section")
        methods = []
        while r := inner.get(at + 24 + 8*len(methods)):
            ref = f["symbols"][r["r_info_sym"]]
            if not (ref["st_info"]["type"] == "STT_FUNC" or
                    self.name(f, ref) != ref.name and ".text" in f["elf"].get_section(ref["st_shndx"]).name):
                break
            methods.append(self.role(f, ref))
        if methods and at not in inner:
            return dict(vtable=list(struct.unpack_from("<2Q", data, at + 8)), methods=methods[:1])
        # A panic location names a source path, which is not compared.
        return dict(location=True)

    def functions(self):
        for f in self.files:
            for s in f["symbols"]:
                n = s["st_shndx"]
                if s["st_info"]["type"] != "STT_FUNC" or not isinstance(n, int):
                    continue
                data = self.data(f, n)
                if s["st_value"] or s["st_size"] != len(data):
                    continue
                fields = []
                for offset, r in sorted(f["relocs"].get(n, {}).items()):
                    kind, ref = r["r_info_type"], f["symbols"][r["r_info_sym"]]
                    field = dict(offset=offset, kind=kind, addend=r["r_addend"])
                    named = self.name(f, ref)
                    if kind == PC32 and not (ref["st_info"]["type"] == "STT_FUNC" or named != ref.name and
                                             ".text" in f["elf"].get_section(ref["st_shndx"]).name):
                        try:
                            field.update(self.constant(f, ref, r["r_addend"], n))
                        except (KeyError, ValueError):
                            field["location"] = True
                    elif kind in (PC32, PLT32, GOTPCREL):
                        field["role"] = self.role(f, ref)
                    else:
                        break
                    fields.append(field)
                else:
                    yield dict(role=self.role(f, s), body=data.hex(), fields=fields)


def extract(directory):
    """Distinct models of both builds."""
    out = {}
    for kind in ("value", "reference"):
        for m in Objects(directory / kind / "objects").functions():
            out.setdefault(json.dumps(m, sort_keys=True), m)
    return [out[k] for k in sorted(out)]


class Image(visitors.Image):
    def read(self, address, size, name=None):
        """As the base method, without copying the rest of the file."""
        for s in self.sections:
            if s["address"] <= address and address + size <= s["address"] + s["size"]:
                require(name in (None, s["name"]), "section")
                at = s["offset"] + address - s["address"]
                return self.data[at:at+size]
        raise ValueError("unmapped address")


def same(model, code):
    """Whether all bytes outside the relocation fields agree."""
    body, at = bytes.fromhex(model["body"]), 0
    if len(body) != len(code):
        return False
    for f in model["fields"]:
        if body[at:f["offset"]] != code[at:f["offset"]]:
            return False
        at = f["offset"] + 4
    return body[at:] == code[at:]


def match(model, code, start, image):
    """Called addresses with their roles, or None if a byte or constant differs."""
    if not same(model, code):
        return None
    edges = []
    for f in model["fields"]:
        value, = struct.unpack_from("<i", code, f["offset"])
        dest = start + f["offset"] + value - f["addend"]
        try:
            if "role" in f:
                if f["kind"] == GOTPCREL:
                    dest = image.relative[dest]
                require(dest in image.fdes or f["role"] == "_Unwind_Resume", "called FDE")
                edges.append((f["role"], dest))
            elif "bytes" in f:
                require(image.read(dest - f["addend"] - 4, len(f["bytes"])//2, ".rodata").hex() == f["bytes"],
                        "constant")
            elif "table" in f:
                at = dest - f["addend"] - 4
                raw = struct.unpack(f"<{len(f['table'])}i", image.read(at, 4*len(f["table"]), ".rodata"))
                require([at + v - start for v in raw] == f["table"], "switch table")
            elif "vtable" in f:
                at = dest - f["addend"] - 4
                words = struct.unpack("<2Q", image.read(at + 8, 16, ".data.rel.ro"))
                require(list(words) == f["vtable"] and not {at+8, at+16} & image.moved, "vtable layout")
                edges += [(r, image.relative[at + 24 + 8*i]) for i, r in enumerate(f["methods"])]
            else:
                image.read(dest, 24, ".data.rel.ro")
        except (ValueError, KeyError):
            return None
    return edges


def replay(models):
    """Match every root, then whatever the matched functions call."""
    image = Image()
    index = defaultdict(lambda: defaultdict(list))
    for i, m in enumerate(models):
        index[m["role"]][len(m["body"])//2].append(i)

    def find(kind, start):
        size = image.fdes[start] - start
        code = image.read(start, size, ".text") if index[kind].get(size) else b""
        return code, [(i, e) for i in index[kind].get(size, ())
                      if (e := match(models[i], code, start, image)) is not None]

    # A root names a visitor vtable whose expecting string is the one of this map.
    text = next(s for s in image.sections if s["name"] == ".text")
    visitor = set()
    for start in image.fdes:
        if text["address"] <= start < text["address"] + text["size"]:
            if find("MapVisitor::fmt", start)[1]:
                visitor.add(start)
    roots = [s for s in sorted(image.fdes) if index[ROOT].get(image.fdes[s] - s)
             and any(("MapVisitor::fmt", v) in e for _, e in find(ROOT, s)[1] for v in visitor)]
    rows, missed, work = {}, defaultdict(set), [(ROOT, s) for s in reversed(roots)]
    while work:
        kind, start = work.pop()
        if start in rows:
            require(rows[start]["role"] == kind, "one role per function")
            continue
        if kind not in index or start in missed[kind]:
            continue
        code, hits = find(kind, start) if start in image.fdes else (b"", [])
        if not hits:
            missed[kind].add(start)
            continue
        i, edges = hits[0]
        fixed = {f["offset"]+j for f in models[i]["fields"] for j in range(4)}
        body = bytes.fromhex(models[i]["body"])
        rows[start] = dict(start=start, end=start+len(code), sha256=digest(code), role=kind, model=i,
                           fits=[j for j, _ in hits], raw_equal=sum(a == b for a, b in zip(code, body)),
                           outside=len(code) - len(fixed))
        work += edges
    used = sorted({r["model"] for r in rows.values()})
    for r in rows.values():
        r["model"] = used.index(r["model"])
        r["fits"] = len(set(r["fits"]) & set(used))
    kinds = {r["role"] for r in rows.values()}
    proof = dict(target_sha256=SHA, visitors=len(visitor), models=[models[i] for i in used],
                 records=[rows[s] for s in sorted(rows) if rows[s]["role"] in OWN],
                 support=[rows[s] for s in sorted(rows) if rows[s]["role"] not in OWN],
                 unmatched={k: sorted(v) for k, v in sorted(missed.items()) if v and k in kinds})
    return proof


def image_of(models):
    return b"".join(bytes.fromhex(m["body"]) for m in models)


def main():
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
    if args.write:
        require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":")) + "\n", encoding="utf-8")
        bodies.write_bytes(image_of(proof["models"]))
    require(json.loads(records.read_bytes()) == proof and bodies.read_bytes() == image_of(proof["models"]),
            "packet drift")
    print(HERE.name, SHA, "builds", len(args.builds))
    print("compiled", len(compiled), "used", len(proof["models"]), "visitor vtables' fmt", proof["visitors"])
    for name in ("records", "support"):
        rows = proof[name]
        size = sum(r["end"]-r["start"] for r in rows)
        print(name, len(rows), "bytes", size, "outside relocations", sum(r["outside"] for r in rows),
              "raw equal", sum(r["raw_equal"] for r in rows), "ambiguous", sum(r["fits"] > 1 for r in rows))
    for kind, n in Counter(r["role"] for r in proof["records"]).most_common():
        print(f"  {kind}: {n} matched, {len(proof['unmatched'].get(kind, ()))} reached but not matched")


if __name__ == "__main__":
    main()
