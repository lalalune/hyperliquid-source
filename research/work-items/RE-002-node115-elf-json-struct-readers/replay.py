"""RE-002 #3929. Match derived JSON struct readers of #115 and the calls between them."""
from collections import defaultdict
from pathlib import Path
import argparse
import importlib.util
import io
import json
import re
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("json_small_map", HERE.parent / "RE-002-node115-elf-json-small-map/replay.py")
maps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(maps)
require, digest, SHA = maps.require, maps.digest, maps.SHA

KINDS = ("first", "second")
GOTPCREL, ABS64, GLOB_DAT = maps.GOTPCREL, 1, 6


def short(name):
    """A demangled name without module paths, except those that state an address."""
    return re.sub(r"\b(?!at_)\w+::(?=\w)", "", name)


class Objects(maps.Objects):
    def role(self, f, s):
        return short(self.names[self.name(f, s)])

    def constant(self, f, s, addend, home):
        try:
            return self.contents(f, s, addend, home)
        except (KeyError, ValueError):
            return dict(unread=True)

    def contents(self, f, s, addend, home):
        if s["st_shndx"] == "SHN_UNDEF":
            f, s = self.globals[s.name]
            if s["st_info"]["type"] == "STT_FUNC":
                return dict(role=self.role(f, s))
        if f["elf"].get_section(s["st_shndx"]).name.startswith(".data.rel.ro"):
            return self.words(f, s, addend + 4)
        found = super().constant(f, s, addend, home)
        if "bytes" in found:
            found["bytes"] = self.pooled(f, s["st_shndx"], bytes.fromhex(found["bytes"])).hex()
        return found

    @staticmethod
    def pooled(f, n, data):
        """One entry of a section of merged constants."""
        pool = re.fullmatch(r"\.rodata\.cst(\d+)", f["elf"].get_section(n).name)
        return data[:int(pool[1])] if pool else data

    def words(self, f, s, at):
        """A constant with pointers: numbers, functions, and the bytes that are pointed to."""
        n = s["st_shndx"]
        data, inner, out = self.data(f, n), f["relocs"].get(n, {}), []
        at += s["st_value"]
        end = s["st_value"] + s["st_size"] if s["st_size"] else len(data)
        require((end - at) % 8 == 0, "constant of words")
        for p in range(at, end, 8):
            if p not in inner:
                out.append(dict(value=int.from_bytes(data[p:p+8], "little")))
                continue
            r = inner[p]
            require(r["r_info_type"] == ABS64, "pointer relocation")
            g, t = f, f["symbols"][r["r_info_sym"]]
            if t["st_shndx"] == "SHN_UNDEF":
                if t.name not in self.globals:
                    out.append(dict(role=self.role(g, t)))
                    continue
                g, t = self.globals[t.name]
            section = g["elf"].get_section(t["st_shndx"]).name
            if section.startswith(".text"):
                out.append(dict(role=self.role(g, t)))
                continue
            require(section.startswith(".rodata"), "pointer to other data")
            pointed = self.pooled(g, t["st_shndx"], self.data(g, t["st_shndx"])[t["st_value"]+r["r_addend"]:])
            size = int.from_bytes(data[p+8:p+16], "little")
            if pointed[:size].endswith(b".rs"):
                # The directory of the crate and its version are not compared.
                path = re.sub(r"^.*?([^/]+?)(-[\d.]+)?(/src/[^/]+)$", r"\1\3", pointed[:size].decode())
                return dict(location=[path, *struct.unpack_from("<2I", data, p + 16)])
            out.append(dict(bytes=pointed.hex()))
        return dict(words=out)

    def functions(self):
        for m in super().functions():
            for field in m["fields"]:
                # Contents were read at the address referred to, so the offset within a section is spent.
                if "role" not in field:
                    field["addend"] = -4
            yield m


class Image(maps.Image):
    """Also knows which imported function a GOT slot holds."""

    def __init__(self):
        super().__init__()
        self.imports = {}
        elf = ELFFile(io.BytesIO(self.data))
        symbols = elf.get_section_by_name(".dynsym")
        for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
            if r["r_info_type"] == GLOB_DAT:
                self.imports[r["r_offset"]] = symbols.get_symbol(r["r_info_sym"]).name


# The target was built with another release of serde_json. Its read.rs is 27 lines
# shorter at this place (RE-002-node115-deps-wave-json-version).
EARLIER = {("serde_json/src/read.rs", 597): 570}


def located(expected, at, image):
    """Whether a panic location states this file, line and column."""
    file, line, column = expected
    try:
        path = image.read(image.relative[at], int.from_bytes(image.read(at + 8, 8, ".data.rel.ro"), "little"), ".rodata")
        return path.endswith(b"/" + file.encode()) and \
            list(struct.unpack("<2I", image.read(at + 16, 8, ".data.rel.ro"))) == [EARLIER.get((file, line), line), column]
    except (ValueError, KeyError):
        return False


def words(expected, at, image):
    """Functions that a constant points to, or None if it has other contents."""
    edges = []
    try:
        for i, word in enumerate(expected):
            p = at + 8*i
            raw = image.read(p, 8, ".data.rel.ro")
            if "value" in word:
                if p in image.moved or int.from_bytes(raw, "little") != word["value"]:
                    return None
            elif "role" in word:
                require(image.relative[p] in image.fdes, "FDE of a pointer")
                edges.append((word["role"], image.relative[p]))
            elif image.read(image.relative[p], len(word["bytes"])//2, ".rodata").hex() != word["bytes"]:
                return None
    except (ValueError, KeyError):
        return None
    return edges


def match(model, code, start, image):
    """As for the maps, with imported functions compared by name."""
    if not maps.same(model, code):
        return None
    local, edges = [], []
    for f in model["fields"]:
        if "location" in f:
            if not located(f["location"], start + f["offset"] + struct.unpack_from("<i", code, f["offset"])[0] + 4, image):
                return None
            continue
        if "words" in f:
            found = words(f["words"], start + f["offset"] + struct.unpack_from("<i", code, f["offset"])[0] + 4, image)
            if found is None:
                return None
            edges += found
            continue
        if f["kind"] == GOTPCREL:
            slot = start + f["offset"] + struct.unpack_from("<i", code, f["offset"])[0] - f["addend"]
            if slot in image.imports:
                if image.imports[slot] != f["role"]:
                    return None
                continue
        local.append(f)
    blank = bytearray.fromhex(model["body"])
    for f in model["fields"]:
        blank[f["offset"]:f["offset"]+4] = code[f["offset"]:f["offset"]+4]
    found = maps.match(dict(model, body=blank.hex(), fields=local), code, start, image)
    return None if found is None else edges + found


READER = "<&mut Deserializer<StrRead> as Deserializer>::deserialize_struct::<"
NAMING = " as Expected>::fmt"


def names_of(model):
    """The functions that write the name of the struct."""
    return {w["role"] for f in model["fields"] for w in f.get("words", ()) if w.get("role", "").endswith(NAMING)
            and "<&str" not in w["role"]}


def extract(directory):
    """The struct readers of both builds, and the functions that write the names of their structs."""
    out = []
    for kind in KINDS:
        rows = list(Objects(directory / kind / "objects").functions())
        named = {r for m in rows if m["role"].startswith(READER) for r in names_of(m)}
        out += [dict(m, kind=kind) for m in rows if m["role"].startswith(READER) or m["role"] in named]
    require(not any("unread" in f for m in out for f in m["fields"]), "every constant is read")
    return sorted(out, key=lambda m: json.dumps(m, sort_keys=True))


def text_of(model):
    """The text that a naming function writes, such as `struct Hardfork`."""
    text, = {bytes.fromhex(f["bytes"]).decode() for f in model["fields"] if "bytes" in f}
    return text


def stated(role):
    """The #115 address in the name of a struct."""
    m = re.search(r"::deserialize_struct::<<at_([0-9a-f]+)::", role)
    return int(m[1], 16) if m else None


def crate(start):
    """The three areas of .text that hold struct readers, each with its own copy of serde_json."""
    return "first" if start < 0x3000000 else "second" if start < 0x5000000 else "third"


def replay(models):
    image = Image()
    text = next(s for s in image.sections if s["name"] == ".text")
    by_size = defaultdict(list)
    for start, end in image.fdes.items():
        if text["address"] <= start < text["address"] + text["size"]:
            by_size[end - start].append(start)
    naming = defaultdict(list)
    for m in models:
        if not m["role"].startswith(READER):
            naming[m["kind"], m["role"]].append(m)
    records, callee = [], defaultdict(set)
    for i, m in enumerate(models):
        if not m["role"].startswith(READER):
            continue
        size, hits = len(m["body"])//2, []
        for start in by_size[size]:
            code = image.read(start, size, ".text")
            edges = match(m, code, start, image)
            if edges is None or stated(m["role"]) not in (None, start):
                continue
            titles = set()
            for role, dest in edges:
                if role in names_of(m):
                    code_of_name = image.read(dest, image.fdes[dest]-dest, ".text")
                    titles |= {text_of(n) for n in naming[m["kind"], role]
                               if match(n, code_of_name, dest, image) is not None}
            if len(titles) == 1:
                hits.append((start, code, edges, *titles))
        require(len(hits) == 1, f"one place for {m['role']}: {[hex(h[0]) for h in hits]}")
        start, code, edges, title = hits[0]
        for role, dest in edges:
            callee[crate(start), role].add(dest)
        fixed = {f["offset"]+j for f in m["fields"] for j in range(4)}
        body = bytes.fromhex(m["body"])
        records.append(dict(start=start, end=start+size, sha256=digest(code), model=i, title=title,
                            raw_equal=sum(a == b for a, b in zip(code, body)), outside=size-len(fixed)))
    require(len({r["start"] for r in records}) == len(records), "one model per place")
    calls = [dict(crate=k, role=r, targets=sorted(v)) for (k, r), v in sorted(callee.items())]
    return dict(target_sha256=SHA, models=models, records=sorted(records, key=lambda r: r["start"]), calls=calls)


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
    rows = proof["records"]
    print(HERE.name, SHA, "builds", len(args.builds))
    print("records", len(rows), "bytes", sum(r["end"]-r["start"] for r in rows),
          "outside relocations", sum(r["outside"] for r in rows), "raw equal", sum(r["raw_equal"] for r in rows))
    print("called functions", len(proof["calls"]), "with one target", sum(len(c["targets"]) == 1 for c in proof["calls"]))


if __name__ == "__main__":
    main()
