"""Compare relocatable functions of one build with node #115 function by function.

Static only: objects and the node are read as bytes. A function matches when its length, every byte outside its
relocation fields, its exception table and its unwind instructions equal the target's, when every operand field
resolves, and when every constant it reaches (string, panic location, switch table, vtable) has the same content.
A call to a function that the build also contains is recorded with the result of comparing that callee.
"""
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records  # noqa: E402

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PCREL, GOT = {2, 4}, {9, 41, 42}
VENDOR = b"/home/ubuntu/hl/code_Mainnet/z_vendor/"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def uleb(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, at


def program(record):
    """Unwind instructions of one FDE record (length word included), without padding."""
    _, at = uleb(record, 16)
    size = uleb(record, 16)[0]
    return record[at+size:].rstrip(b"\0")


class Target:
    def __init__(self):
        self.image = Path(NODE).read_bytes()
        assert sha(self.image) == SHA
        self.elf = ELFFile(io.BytesIO(self.image))
        self.parts = [(s["sh_addr"], s["sh_size"], s["sh_offset"]) for s in self.elf.iter_sections()
                      if s["sh_addr"] and s["sh_type"] != "SHT_NOBITS"]
        self.fdes = {r["start"]: r for r in eh_frame_records(self.image)[1]}
        names = self.elf.get_section_by_name(".dynsym")
        self.slots, self.imports = {}, {}
        for part in (".rela.dyn", ".rela.plt"):
            table = self.elf.get_section_by_name(part)
            if table is None:
                continue
            for at, info, value in struct.iter_unpack("<QQq", table.data()):
                if info & 0xffffffff == 8:
                    self.slots[at] = value
                elif info >> 32:
                    self.imports[at] = names.get_symbol(info >> 32).name

    def read(self, address, size):
        for start, length, offset in self.parts:
            if start <= address and address+size <= start+length:
                return self.image[offset+address-start:offset+address-start+size]
        raise ValueError(f"unmapped {address:#x}")

    def body(self, start):
        return self.read(start, self.fdes[start]["end"]-start)

    def frame(self, start):
        at = self.fdes[start]["fde"]
        size = struct.unpack("<I", self.read(at, 4))[0]
        return self.read(at, size+4)


class Unit:
    """One relocatable object."""
    def __init__(self, path):
        self.path = path
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL"
        self.sections = list(elf.iter_sections())
        self.symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
        self.links, self.names = {}, {}
        for i, part in enumerate(self.sections):
            self.names.setdefault(part.name, i)
            if part["sh_type"] == "SHT_RELA":
                self.links[part["sh_info"]] = sorted(
                    (r["r_offset"], r["r_info_type"], r["r_addend"], r["r_info_sym"]) for r in part.iter_relocations())
        self.cache = {}

    def data(self, index):
        if index not in self.cache:
            self.cache[index] = self.sections[index].data()
        return self.cache[index]

    def reference(self, number):
        """(name, section index or None, value)"""
        symbol = self.symbols[number]
        index = symbol["st_shndx"]
        if symbol["st_info"]["type"] == "STT_SECTION":
            return self.sections[index].name, index, 0
        return symbol.name, index if isinstance(index, int) else None, symbol["st_value"]


class Function:
    def __init__(self, unit, symbol):
        self.unit, self.name = unit, symbol.name
        self.section, self.at, self.size = symbol["st_shndx"], symbol["st_value"], symbol["st_size"]
        self.code = unit.data(self.section)[self.at:self.at+self.size]
        self.links = [(o-self.at, k, a, n) for o, k, a, n in unit.links.get(self.section, [])
                      if self.at <= o < self.at+self.size]

    def masked(self):
        code = bytearray(self.code)
        for offset, *_ in self.links:
            code[offset:offset+4] = bytes(4)
        return bytes(code)

    def table(self):
        index = self.unit.names.get(".gcc_except_table."+self.name)
        if index is None:
            return None
        data = bytearray(self.unit.data(index))
        for offset, kind, *_ in self.unit.links.get(index, []):
            data[offset:offset+(8 if kind in (1, 24) else 4)] = bytes(8 if kind in (1, 24) else 4)
        return bytes(data), [r[0] for r in self.unit.links.get(index, [])]

    def frame(self):
        index = self.unit.names[".eh_frame"]
        data = self.unit.data(index)
        for offset, _, addend, number in self.unit.links.get(index, []):
            _, section, value = self.unit.reference(number)
            if section == self.section and value+addend == self.at:
                start = offset-8
                size = struct.unpack_from("<I", data, start)[0]
                if struct.unpack_from("<I", data, offset+4)[0] == self.size:
                    return data[start:start+4+size]
        raise ValueError("no frame for "+self.name)


class Build:
    def __init__(self, folder, pattern="*.o"):
        self.functions, self.units, self.data = {}, [], {}
        for path in sorted(Path(folder).rglob(pattern)):
            if path.read_bytes()[:4] != b"\x7fELF":
                continue
            unit = Unit(path)
            self.units.append(unit)
            for symbol in unit.symbols:
                if symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_size"] and isinstance(symbol["st_shndx"], int):
                    self.functions.setdefault(plain(symbol.name), []).append(Function(unit, symbol))
                elif symbol["st_info"]["type"] == "STT_OBJECT" and symbol["st_info"]["bind"] == "STB_GLOBAL" \
                        and symbol["st_size"] and isinstance(symbol["st_shndx"], int):
                    self.data[symbol.name] = (unit, symbol["st_shndx"], symbol["st_value"], symbol["st_size"])

    def find(self, pattern, size=None):
        found = [f for name, group in self.functions.items() if re.search(pattern, name) for f in group
                 if size in (None, f.size)]
        bodies = {f.masked() for f in found}
        if len(bodies) != 1:
            raise ValueError(f"{pattern}: {len(bodies)} bodies, sizes {sorted({f.size for f in found})}")
        return found[0]


def plain(name):
    return re.sub(r"\.llvm\.\d+$", "", name)


def tidy(name):
    """A symbol without the crate hashes, which follow the checkout path, and the back-references they shift."""
    name = re.sub(r"Cs[0-9A-Za-z]+_(?=\d)", "Cs_", plain(name.removeprefix(".text.")))
    return re.sub(r"B[0-9A-Za-z]{0,3}_", "B_", name) if name.startswith("_R") else name


def printable(data):
    return bool(data) and all(32 <= b < 127 or b in (9, 10, 13) for b in data)


class Checker:
    def __init__(self, target, build):
        self.target, self.build, self.memo = target, build, {}

    def constant(self, unit, index, at, address, size, depth=0):
        """Compare one constant's bytes and pointers. Returns a description or raises ValueError."""
        data = unit.data(index)
        links = [r for r in unit.links.get(index, []) if at <= r[0] < at+size]
        want, have = bytearray(data[at:at+size]), bytearray(self.target.read(address, size))
        out = []
        for offset, kind, addend, number in links:
            if kind != 1:
                raise ValueError("constant relocation %d" % kind)
            want[offset-at:offset-at+8] = have[offset-at:offset-at+8] = bytes(8)
            name, section, value = unit.reference(number)
            place = address+offset-at
            if place in self.target.imports:
                if self.target.imports[place] != name:
                    raise ValueError("import in constant")
                out.append(name)
                continue
            dest = self.target.slots[place]
            if section is None or self.executable(unit, section):
                out.append(self.callee(name, dest))
                continue
            length = struct.unpack_from("<Q", data, offset+8)[0] if offset+16 <= len(data) else 0
            whole = len(unit.data(section))-(value+addend)
            if unit.links.get(section):
                out.append(self.constant(unit, section, value+addend, dest, whole, depth+1))
                continue
            text = unit.data(section)[value+addend:value+addend+min(length, whole)] if length else b""
            if text.endswith(b".rs"):
                path = self.target.read(dest, 200)
                found = path[:path.index(b".rs")+3]
                tail = found[len(VENDOR):] if found.startswith(VENDOR) else found
                if not (found == text or found.startswith(VENDOR) and crate_path(text) == crate_path(tail)):
                    raise ValueError(f"location {text} against {found}")
                line = struct.unpack_from("<II", data, offset+16)
                if len(found) != length:
                    want[offset-at+8:offset-at+16] = have[offset-at+8:offset-at+16]
                out.append(f"{found.decode()}:{line[0]}:{line[1]}")
            else:
                if text != self.target.read(dest, len(text)):
                    raise ValueError("string %r" % text[:40])
                out.append(text.decode("latin1"))
        if want != have:
            raise ValueError(f"constant at {address:#x}")
        return out[0] if len(out) == 1 else out

    @staticmethod
    def executable(unit, section):
        return bool(unit.sections[section]["sh_flags"] & 4)

    def callee(self, name, dest):
        name = plain(name.removeprefix(".text."))
        row = dict(function=tidy(name), target=dest)
        frame = self.target.fdes.get(dest)
        if frame is None:
            stub = self.target.read(dest, 16)
            at = stub.find(b"\xff\x25")
            slot = dest+at+6+struct.unpack_from("<i", stub, at+2)[0] if 0 <= at <= 5 else None
            if self.target.imports.get(slot) != name:
                raise ValueError(f"{name}: {dest:#x} is not a function start")
            row["import_slot"] = slot
            return row
        row["target_length"] = frame["end"]-dest
        group = self.build.functions.get(name)
        if group:
            row["built_length"] = group[0].size
            row["same_body"] = any(f.size == row["target_length"] and self.bytes_equal(f, dest) for f in group)
        return row

    def bytes_equal(self, function, start):
        body = bytearray(self.target.body(start))
        for offset, *_ in function.links:
            body[offset:offset+4] = bytes(4)
        return bytes(body) == function.masked()

    def switch(self, function, start, index, first, address):
        unit, data = function.unit, function.unit.data(index)
        entries, links = [], {r[0]: r for r in unit.links.get(index, [])}
        others = [value+addend+4 for _, kind, addend, number in function.links if kind == 2
                  for _, section, value in [unit.reference(number)] if section == index]
        end = min([x for x in others if x > first], default=len(data))
        at = first
        while at in links and at < end:
            _, kind, addend, number = links[at]
            _, section, value = unit.reference(number)
            if kind != 2 or section != function.section:
                break
            entry = value+addend-(at-first)-function.at
            if not 0 < entry < function.size:
                break
            word = struct.unpack("<i", self.target.read(address+at-first, 4))[0]
            if address+word-start != entry:
                raise ValueError(f"switch entry {(at-first)//4}")
            entries.append(entry)
            at += 4
        if not entries:
            raise ValueError("not a switch table")
        return entries

    def operand(self, function, start, link):
        offset, kind, addend, number = link
        unit = function.unit
        name, section, value = unit.reference(number)
        field = struct.unpack("<i", self.target.read(start+offset, 4))[0]
        place = field+start+offset
        dest = place-addend
        row = dict(offset=offset, width=4, kind=kind, addend=addend, symbol=tidy(name))
        if kind in GOT:
            slot = place+4
            assert addend == -4
            row["slot"] = slot
            if slot in self.target.imports:
                if self.target.imports[slot] != name:
                    raise ValueError(f"import {name} against {self.target.imports[slot]}")
                return row
            row["destination"] = self.target.slots[slot]
            if section is None or self.executable(unit, section):
                row["callee"] = self.callee(name, row["destination"])
            return row
        if kind not in PCREL:
            raise ValueError(f"relocation {kind}")
        if section is None and name in self.build.data:
            unit, section, value, size = self.build.data[name]
            row["destination"] = dest
            row["constant"] = self.constant(unit, section, value, dest, size)
            return row
        if section is None or self.executable(unit, section):
            row["destination"] = dest
            if section is not None and name.startswith(".text"):
                owner = [f for g in self.build.functions.values() for f in g
                         if f.unit is unit and f.section == section and f.at == value+addend+4]
                name, row["destination"] = owner[0].name, place+4
            if section is None or kind == 4 or name.startswith("_"):
                row["callee"] = self.callee(name, row["destination"])
            return row
        # data: the constant begins at the symbol, or at addend+4 inside a section symbol
        start_at = value+addend+4 if unit.symbols[number]["st_info"]["type"] == "STT_SECTION" else value
        address = place+4 if start_at != value else dest
        row["destination"] = address
        if unit.sections[section]["sh_type"] == "SHT_NOBITS":
            row["constant"] = "zero-initialised"
            return row
        if ".rodata." in unit.sections[section].name and plain(function.name) in unit.sections[section].name:
            row["constant"] = dict(switch=self.switch(function, start, section, start_at, address))
            return row
        size = unit.symbols[number]["st_size"] or len(unit.data(section))-start_at
        links = [r for r in unit.links.get(section, []) if start_at <= r[0] < start_at+size]
        if links:
            row["constant"] = self.constant(unit, section, start_at, address, size)
            return row
        text = unit.data(section)[start_at:start_at+size]
        if text != self.target.read(address, size):
            raise ValueError(f"constant {text[:32]!r} at {address:#x}")
        row["constant"] = text.decode("latin1") if printable(text) else text.hex()
        return row

    def compare(self, function, start):
        target = self.target.body(start)
        if len(target) != function.size:
            raise ValueError(f"length {function.size} against {len(target)}")
        if not self.bytes_equal(function, start):
            raise ValueError("bytes outside relocation fields")
        rows = [self.operand(function, start, link) for link in function.links]
        seen = {}
        for row in rows:
            if row["symbol"].startswith((".rodata", ".text", ".Lanon", "anon.", "alloc_")):
                continue
            here = row.get("destination")
            if seen.setdefault(row["symbol"], here) != here and function.unit is not None:
                row["second_copy"] = True
        frame, table = self.target.fdes[start], function.table()
        assert (table is None) == (frame["lsda"] is None)
        if table is not None:
            data, fields = table
            have = bytearray(self.target.read(frame["lsda"], len(data)))
            for offset in fields:
                have[offset:offset+4] = bytes(4)
            if bytes(have) != data:
                raise ValueError("exception table")
        if program(function.frame()) != program(self.target.frame(start)):
            raise ValueError("unwind instructions")
        raw = sum(a == b for a, b in zip(function.code, target))
        return dict(start=start, end=start+len(target), symbol=tidy(function.name), length=len(target),
                    raw_equal=raw, outside_fields=len(target)-4*len(rows), relocations=rows,
                    exception_table=0 if table is None else len(table[0]),
                    source_body_sha256=sha(function.code), target_body_sha256=sha(target))


def crate_path(path):
    """`serde_json-1.0.151/src/ser.rs` and `.../serde_json/src/ser.rs` name the same file."""
    text = path.decode()
    parts = text.split("/src/")
    return re.sub(r"-\d+\.\d+\.\d+[^/]*$", "", parts[-2].split("/")[-1]).replace("_", "-"), parts[-1]


def controls(checker, function, start):
    """Every single-byte change outside the fields, a wrong extent and a shifted window must be rejected."""
    body = checker.target.body(start)
    mask = {k for r in function.links for k in range(r[0], r[0]+4)}
    source = function.masked()
    assert all((body[k] ^ 1) != source[k] for k in range(len(body)) if k not in mask)
    for shift in (-1, 1):
        moved = bytearray(checker.target.read(start+shift, len(body)))
        for k in mask:
            moved[k] = 0
        assert bytes(moved) != source
    return len(body)-len(mask)


def replay(here):
    """Without a build: compare the stored bodies with the node again."""
    target, document = Target(), json.loads((here/"census.json").read_bytes())
    code = (here/"bodies.bin").read_bytes()
    for row in document["records"]:
        body = bytearray(code[row["source_offset"]:row["source_offset"]+row["length"]])
        assert sha(body) == row["source_body_sha256"]
        want = bytearray(target.body(row["start"]))
        assert sha(want) == row["target_body_sha256"] and target.fdes[row["start"]]["end"] == row["end"]
        for link in row["relocations"]:
            place = row["start"]+link["offset"]+4
            field = int.from_bytes(want[link["offset"]:link["offset"]+4], "little", signed=True)
            if "slot" in link:
                assert place+field == link["slot"]
            for data in (body, want):
                data[link["offset"]:link["offset"]+4] = bytes(4)
        assert body == want
        print(f"{row['start']:#x} {row['length']} bytes agree outside {len(row['relocations'])} fields")


def census(here, specs, folders, save, extra=None):
    """specs: dicts with start, find, id, label, component, dependency (or None), source_kind."""
    target = Target()
    results = []
    for folder in folders:
        build = Build(folder)
        checker = Checker(target, build)
        code, rows = b"", []
        for spec in specs:
            frame = target.fdes[spec["start"]]
            function = build.find(spec["find"], frame["end"]-spec["start"])
            row = checker.compare(function, spec["start"])
            row["bytes_checked"] = controls(checker, function, spec["start"])
            row["source_offset"] = len(code)
            code += function.code
            rows.append(row)
        results.append((code, rows, extra(checker) if extra else None))
    if any(r != results[0] for r in results[1:]):
        raise ValueError("builds differ")
    code, rows, more = results[0]
    document = dict(target_sha256=SHA, records=rows)
    if more is not None:
        document["additional"] = more
    text = (json.dumps(document, indent=1)+"\n").encode()
    for name, data in (("bodies.bin", code), ("census.json", text)):
        if save:
            (here/name).write_bytes(data)
        assert (here/name).read_bytes() == data, name+" changed"
        print(name, sha(data))
    for row in rows:
        fields = len(row["relocations"])
        print(f"{row['start']:#x} {row['length']} bytes, raw {row['raw_equal']}, "
              f"{row['outside_fields']}/{row['outside_fields']} outside {fields} fields")
    print(len(folders), "builds agree")


def delta(here, specs, records, bodies_sha, census_sha):
    source, evidence = str(here/"bodies.bin"), str(here/"census.json")
    windows = []
    for i, (spec, row) in enumerate(zip(specs, records, strict=True)):
        assert spec["start"] == row["start"]
        window = dict(id=spec["id"], target="node115", component=spec["component"], label=spec["label"],
                      start=row["start"], end=row["end"], target_body_sha256=row["target_body_sha256"],
                      source=dict(path=source, encoding="binary", offset=row["source_offset"], length=row["length"],
                                  body_sha256=row["source_body_sha256"]),
                      source_kind=spec["source_kind"],
                      boundary_basis="Complete .text FDE and STT_FUNC; operands, constants, switch tables, LSDA and "
                                     "unwind instructions compared.",
                      evidence=evidence,
                      relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        if spec.get("dependency"):
            window["dependency"] = spec["dependency"]
        windows.append(window)
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


def register(here, shards):
    """Register with the repository tool, then move the rows into the shard for their component and dependency."""
    from register_census_delta import register as add
    add(here.resolve())
    index = Path("research/byte-windows.json")
    document = json.loads(index.read_text())
    mine = [w for w in document["windows"] if w["evidence"] == str(here/"census.json")]
    for shard in sorted({shards[w["component"], w.get("dependency")] for w in mine}):
        assert shard in document["shards"]
        rows = json.loads(Path(shard).read_text())
        rows["windows"] += [w for w in mine if shards[w["component"], w.get("dependency")] == shard]
        Path(shard).write_text(json.dumps(rows, separators=(",", ":"))+"\n")
    document["windows"] = [w for w in document["windows"] if w not in mine]
    index.write_text(json.dumps(document, separators=(",", ":"))+"\n")
    print("registered", len(mine), "windows")


def sizes(folder, pattern):
    """Lengths of the functions of a control build whose symbol matches."""
    return sorted({f.size for name, group in Build(folder).functions.items() if re.search(pattern, name) for f in group})


def main(here, specs, shards, folder, extra=None, control=None):
    """[DIR DIR [--write]] | --register. Without build directories the stored bodies are compared again."""
    args = sys.argv[1:]
    if not args:
        return replay(here)
    if args == ["--register"]:
        return register(here, shards)
    builds = [Path(p) for p in args[:2]]
    assert not builds[0].samefile(builds[1]) and args[2:] in ([], ["--write"])
    census(here, specs, [b/folder for b in builds], args[2:] == ["--write"], extra)
    for build in builds:
        if control:
            print(control(build))
