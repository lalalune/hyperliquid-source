"""Resolve Rust 1.95.0 sysroot calls and static data references in node #115."""
import argparse
from collections import defaultdict
from itertools import product
import json
from math import prod
from pathlib import Path
import re
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
STD = HERE.parent / "RE-002-node115-std-census"
THIN = HERE.parent / "RE-002-node115-thinlto-std-vendor-census"
LAYOUT = HERE.parent / "RE-002-node115-rawvec-layout-link"
S = runpy.run_path(str(HERE.parent / "RE-002-node115-core-sort-link" / "rebuild.py"))
C, require, digest = S["CENSUS"], S["require"], S["digest"]
AR = runpy.run_path(str(STD / "census.py"))["ar_members"]


class Object:
    """Retain section symbols, source values and anonymous data for ELF64 rlib members."""

    def __init__(self, data):
        self.data = data
        shoff, = struct.unpack_from("<Q", data, 40)
        stride, count, strings = struct.unpack_from("<HHH", data, 58)
        require(0 < count < 0xff00 and strings < count, "unexpected sysroot ELF section count")
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * stride) for i in range(count)]

        def string(index, offset):
            first = self.sh[index][4] + offset
            return data[first:data.index(0, first)].decode()

        self.sections = [string(strings, s[0]) for s in self.sh]
        symbols, = [s for s in self.sh if s[1] == 2]
        table = []
        self.functions = {}
        for at in range(symbols[4], symbols[4] + symbols[5], 24):
            ptr, info, _, sec, value, size = struct.unpack_from("<IBBHQQ", data, at)
            name = string(symbols[6], ptr)
            table.append((name, sec, value, size))
            if info & 15 == 2 and 0 < sec < count and value == 0 and size == self.sh[sec][5]:
                self.functions[name] = sec
        self.fields = defaultdict(list)
        for s in self.sh:
            if s[1] != 4:
                continue
            for at in range(s[4], s[4] + s[5], 24):
                offset, info, addend = struct.unpack_from("<QQq", data, at)
                self.fields[s[7]].append((offset, info & 0xffffffff, addend, table[info >> 32]))

    def section(self, index):
        s = self.sh[index]
        return self.data[s[4]:s[4] + s[5]]


def objects(libdir, std):
    result = {}
    for artifact in std["inputs"]:
        if "compiler_builtins" in artifact["file"]:
            continue
        blob = (libdir / artifact["file"]).read_bytes()
        require(digest(blob) == artifact["sha256"], "wrong published rlib")
        wanted = {r["member"] for r in std["records"] if r["rlib"] == artifact["file"]}
        for member, obj in AR(blob):
            if member in wanted:
                result[member] = Object(obj)
    return result


def anchor_table(std, thin):
    anchors, extra, repeated = {}, defaultdict(list), set()
    for r in std["records"]:
        for name in [r["symbol"], *r.get("aliases", [])]:
            if name in anchors:
                repeated.add(name)
            anchors[name] = STD, r
    for r in thin["records"]:
        name = re.sub(r"\.llvm\.\d+$", "", r["symbol"])
        if name.startswith("_R") and name not in anchors:
            extra[name].append(r)
    for name, copies in extra.items():
        if len(copies) == 1:
            anchors[name] = THIN, copies[0]
    return {n: item for n, item in anchors.items() if n not in repeated}


class Resolver:
    def __init__(self, node, anchors, read, unwind):
        sections = {s["name"]: s for s in C["sections"](node)}

        def section(name):
            row = sections[name]
            return node[row["offset"]:row["offset"] + row["size"]]

        self.anchors = anchors
        self.read = read
        self.unwind = unwind
        self.used = {}
        self.archive = {p: (p / "bodies.bin").read_bytes() for p in (STD, THIN)}
        self.ro = section(".rodata")
        self.ro_va = sections[".rodata"]["address"]
        data = section(".data.rel.ro")
        base = sections[".data.rel.ro"]["address"]
        got = sections[".got"]
        self.locations = defaultdict(list)
        self.slots = defaultdict(list)
        syms, strings = section(".dynsym"), section(".dynstr")
        for slot, info, addend in struct.iter_unpack("<QQq", section(".rela.dyn")):
            if got["address"] <= slot < got["address"] + got["size"]:
                if info == 8:
                    self.slots[addend].append(slot)
                elif info & 0xffffffff == 6 and addend == 0:
                    index, = struct.unpack_from("<I", syms, 24 * (info >> 32))
                    self.slots[strings[index:strings.index(0, index)].decode()].append(slot)
            if info == 8 and base <= slot <= base + len(data) - 24:
                if self.ro_va <= addend < self.ro_va + len(self.ro):
                    at = slot - base
                    self.locations[data[at + 8:at + 24]].append((slot, addend - self.ro_va))

    def verify_anchor(self, name):
        packet, row = self.anchors[name]
        if name not in self.used:
            offset = row["source_offset"]
            obj = self.archive[packet][offset:offset + row["end"] - row["start"]]
            require(digest(obj) == row["source_body_sha256"] and
                    C["compare"](obj, self.read(row), row["relocations"])["relocation_qualified"],
                    "external reference attribution")
            self.used[name] = dict(packet=packet.name, va=row["start"], source_sha256=digest(obj))
        return row["start"]

    def options(self, obj, kind, ref):
        symbol, index, value, size = ref
        section = obj.sections[index]
        name = symbol or section.removeprefix(".text.").removeprefix("unlikely.").removeprefix("cold.")
        if kind == 9:
            key = self.verify_anchor(name) if name in self.anchors else name
            return sorted(self.slots[key])
        if kind == 4 and name == "_Unwind_Resume":
            return [self.unwind]
        if kind in (2, 4) and name in self.anchors:
            return [self.verify_anchor(name)]
        if kind != 2 or not index:
            return []
        raw, fields = obj.section(index), obj.fields[index]
        if section.startswith(".data.rel.ro.") and len(raw) == 24 and len(fields) == 1 and value == 0:
            offset, target_kind, add, (_, i, val, _) = fields[0]
            if (offset, target_kind) != (0, 1) or not obj.sections[i].startswith(".rodata"):
                return []
            length, = struct.unpack_from("<Q", raw, 8)
            path = obj.section(i)[val + add:val + add + length]
            if not 8 <= length == len(path) <= 512 or not path.endswith(b".rs"):
                return []
            return sorted(slot for slot, pos in self.locations[raw[8:]]
                          if self.ro[pos:pos + length] == path)
        if not section.startswith(".rodata") or fields:
            return []
        if not size:
            if section.startswith(".rodata.cst"):
                size = int(section[11:])
            elif section == ".rodata.str1.1":
                size = raw.find(b"\0", value) - value + 1
            else:
                size = len(raw) - value
        if not 8 <= size <= 2048 or value + size > len(raw):
            return []
        needle = raw[value:value + size]
        hits = []
        at = self.ro.find(needle)
        while at >= 0 and len(hits) <= 32:
            hits.append(self.ro_va + at)
            at = self.ro.find(needle, at + 1)
        return hits if len(hits) <= 32 else []


def place(raw, fields, va, bindings):
    code = bytearray(raw)
    for pos, kind, addend, key in fields:
        require(kind in (2, 4, 9) and raw[pos:pos + 4] == bytes(4), "source field")
        struct.pack_into("<i", code, pos, bindings[key] + addend - va - pos)
    return bytes(code)


def generate(libdir):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong #115 ELF")
    read, _, fixed = S["index_node"](node)
    std_data, thin_data = [(p / "census.json").read_bytes() for p in (STD, THIN)]
    std, thin = json.loads(std_data), json.loads(thin_data)
    done = {r["id"] for r in json.loads((LAYOUT / "linked-comparison.json").read_bytes())["records"]}
    members = objects(libdir, std)
    resolve = Resolver(node, anchor_table(std, thin), read, fixed["_Unwind_Resume"])
    archive, search = bytearray(), bytearray()
    placed, finite, deferred, failed = [], [], [], []
    for row in sorted(std["records"], key=lambda r: r["start"]):
        va = row["start"]
        identifier = f"node115-std-{va:x}"
        if row["raw_equal"] or row["dependency"] == "compiler-builtins" or identifier in done:
            continue
        obj = members[row["member"]]
        index = obj.functions[row["symbol"]]
        raw = obj.section(index)
        fields = sorted(obj.fields[index])
        require(digest(raw) == row["source_body_sha256"] and
                [f[:3] for f in fields] == [(r["offset"], r["kind"], r["addend"])
                                            for r in row["relocations"]], "sysroot source evidence")
        options, labels, occurrences = {}, {}, []
        for offset, kind, addend, ref in fields:
            key = kind, ref
            if key not in options:
                options[key] = resolve.options(obj, kind, ref)
                labels[key] = len(labels)
            occurrences.append((offset, kind, addend, labels[key]))
        count = prod(len(q) for q in options.values())
        if not 1 <= count <= 256:
            deferred.append(identifier)
            continue
        trials = {place(raw, occurrences, va, values): values for values in product(*options.values())}
        require(len(trials) == count, "identical output for different placements")
        native = read(row)
        if native not in trials:
            failed.append(dict(id=identifier, predicted=[digest(t) for t in trials],
                               differing_offsets=[[i for i in range(len(t)) if t[i] != native[i]] for t in trials]))
            continue
        bindings = trials[native]
        linked = place(raw, occurrences, va, bindings)
        wrong = fixed["memcpy"] if bindings[0] == fixed["memcmp"] else fixed["memcmp"]
        bad = place(raw, occurrences, va, (wrong, *bindings[1:]))
        require(linked == native and bad != native, "corruption control")
        code, records = (archive, placed) if count == 1 else (search, finite)
        entries = [dict(symbol=s or obj.sections[i], index=i, value=v, size=l, candidates=hits)
                   for (_, (s, i, v, l)), hits in options.items()]
        records.append(dict(id=identifier, source_symbol=row["symbol"], dependency=row["dependency"],
                            offset=len(code), length=len(raw), sha256=digest(linked),
                            before_raw_equal_bytes=sum(a == b for a, b in zip(raw, native)),
                            fields=occurrences, references=entries, bindings=bindings, candidates=count,
                            wrong_binding_mismatches=sum(a != b for a, b in zip(bad, native))))
        code.extend(linked)
    require((len(placed), len(finite), len(deferred), len(failed)) == (103, 15, 140, 2), "cohort size")
    output = {}
    for name, code, records in (("linked", archive, placed), ("finite", search, finite)):
        report = dict(target_sha256=S["TARGET"], census_sha256=digest(std_data),
                      thinlto_sha256=digest(thin_data), bytes=len(code), linked_sha256=digest(code),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
        if name == "linked":
            report.update(anchors=resolve.used, deferred=deferred, failures=failed)
        report["records"] = records
        output[name + "-code.bin"] = bytes(code)
        output[name + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    libdir = subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir",
                                      "--target", "x86_64-unknown-linux-gnu"], text=True).strip()
    for name, data in generate(Path(libdir)).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
