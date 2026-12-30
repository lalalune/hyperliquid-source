"""Check Exchange byte-reader failure paths and Serde Expected text on #115."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VISITOR = "RE-002-node115-serde-exchange-byte-visitor"
SEEDS = "RE-002-node115-serde-exchange-sequence-children"
NUMERIC = {12, 17, 24, 25, 55}
MAPS = {19, 21, 34, 49}
MAP_TEXT = b"a map or a sequence of tuples"
HEADER = struct.pack("<QQQQ", 0, 0, 1, 0)
# Empirical role placements. Check the dynamic relocations separately.
GOT = {
    "Unexpected": (0x64DFED0, 0x5C4F380),
    "panic_const_add_overflow": (0x64DF520, 0x1681DA0),
    "format_inner": (0x64DF6E8, 0x141E3A0),
    "_rjem_je_malloc": (0x64DF480, 0x6355830),
    "handle_error": (0x64DF498, 0x141E264),
    "memcpy": (0x64DF508, None),
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def edge(body, va, pos):
    return va + pos + 4 + struct.unpack_from("<i", body, pos)[0]


class Objects:
    def __init__(self, api, path):
        self.defs = defaultdict(list)
        self.name = api["name"]
        for objfile in sorted(path.glob("*.rcgu.o")):
            data = objfile.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            obj = api["Object"](data)
            for sym in obj.syms:
                if sym[0] and sym[1] in (1, 2) and sym[2] and sym[4]:
                    self.defs[sym[0]].append((obj, sym))
        self.parent, = [name for name in self.defs if "read_exchange" in name]
        self.code, links = self.get(self.parent)
        self.calls = {p-1: name for p, k, add, name in links if k == 4 and add == -4}

    def get(self, name):
        (obj, sym), = self.defs[name]
        code = obj.symbol_bytes(sym)
        check(sym[1] == 1 or (sym[3] == 0 and code == obj.section(sym[2])), ("whole symbol", name))
        refs = []
        for i, k, a, other in sorted(obj.rels(sym[2])):
            if not sym[3] <= i < sym[3] + sym[4]:
                continue
            i -= sym[3]
            key = self.name(obj, other)
            if other[1] == 3 and key.startswith(".rodata.") and key not in self.defs:
                sec = other[2]
                self.defs[key].append((obj, (key, 1, sec, 0, len(obj.section(sec)))))
            refs.append((i, k, a, key))
        return code, refs

    def formatter(self, table):
        data, (ref,) = self.get(table)
        check(data == HEADER and ref[:3] == (24, 1, 0), "expected table header")
        code, (fmtref,) = self.get(ref[3])
        check(len(code) == 25 and fmtref[:3] == (14, 2, -4), "formatter PC32")
        literal, links = self.get(fmtref[3])
        check(not links and len(literal) == struct.unpack_from("<I", code, 19)[0], "expected length")
        return code, fmtref, literal


def replay(root, prior, build):
    sys.path.insert(0, str(root/"tools"))
    from byte_progress import compare
    from fde_extents import fde_extents
    items = root / "research/work-items"
    api = runpy.run_path(str(items/"RE-001-node115-lock-name/rebuild.py"))
    seeds = json.loads((items/SEEDS/"records.json").read_text(encoding="utf-8"))
    previous = json.loads((items/VISITOR/"records.json").read_text(encoding="utf-8"))
    image = (root/"artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == previous["target"] == seeds["target_sha256"] == DIGEST, "target")
    frames = {r["start"]: r["end"] for r in fde_extents(image)[1] if r["section"] == ".text"}
    imports = api["LIFE"]["dynamic_symbols"](image)
    dyn = api["PREV"]["relative_relocations"](image)
    for role, (slot, addr) in GOT.items():
        if addr is None:
            check(imports[slot] == role, role)
        else:
            check(dyn[slot] == addr and addr in frames, role)

    def read(va, n):
        return api["read_va"](image, va, n)

    def body(va):
        return read(va, frames[va]-va)

    old = Objects(api, prior/"bits/direct")
    obj = Objects(api, build/"direct")
    check(obj.code == old.code == (items/VISITOR/"bodies.bin").read_bytes(), "parent drift")

    blob = bytearray()
    pieces = {}
    functions = {}
    paths = []
    literals = {}
    controls = defaultdict(int)

    def keep(code):
        key = digest(code)
        if key not in pieces:
            pieces[key] = dict(offset=len(blob), size=len(code))
            blob.extend(code)
        return key

    def verify(va, role, code, refs, placements):
        target = body(va)
        check(len(code) == len(target) and len(refs) == len(placements), ("extent", hex(va), role))
        record = dict(source=keep(code), role=role, start=va, end=frames[va], native=digest(target))
        linked = bytearray(code)
        fields = []
        for (pos, k, a, name), (expected, dest) in zip(refs, placements):
            check(k in (2, 4, 9) and a == -4 and linked[pos:pos+4] == bytes(4), "RELA")
            if k == 9:
                check(expected in name and dest == GOT[expected][0], ("GOT", name, expected))
            if k == 4:
                check(code[pos-1] == 232, "call")
            struct.pack_into("<i", linked, pos, dest+a-va-pos)
            fields.append(dict(offset=pos, kind=k, addend=a, width=4, role=expected, to=dest))
        check(linked == target, ("linked mismatch", hex(va), role))
        if va not in functions:
            for field in fields:
                bad = bytearray(linked)
                bad[field["offset"]] ^= 1
                check(bad != target, "corrupt placement")
                controls["corrupt_destination"] += 1
        metrics = compare(code, target, fields)
        check(metrics["non_relocation_difference_offsets"] == [], "unexplained bytes")
        record.update(fields=fields, comparison=metrics, placed=digest(linked))
        check(functions.setdefault(va, record) == record, ("inconsistent callee", hex(va)))
        return fields

    for side, parent in enumerate(previous["records"]):
        parent_va = parent["start"]
        native = body(parent_va)
        check(digest(native) == parent["target_body_sha256"], "parent FDE")
        expected = (0x2D49FB0, 0x452A050)[side]
        custom = (0x18BE120, 0x3046740)[side]
        location = (0x642E2B8, 0x6473F88)[side]
        lsize, line, column = struct.unpack("<QII", read(location+8, 16))
        suffix = b"/serde_core/src/de/value.rs"
        check(read(dyn[location], lsize).endswith(suffix) and (line, column) == (1096, 17), "location")
        for row in seeds["variants"]["direct"]["records"]:
            i, offset = row["index"], row["native_call_offset"]
            entry = edge(native, parent_va, offset+1)
            check(native[offset] == 232 and entry == row["callees"][side]["start"], "entry")
            name, saved = obj.calls[offset], old.calls[offset]
            code, refs = obj.get(name)
            check(code == old.get(saved)[0] and digest(code) == row["source"]["sha256"], "child drift")
            path = dict(parent=parent_va, field=row["field"], field_type=row["field_type"], index=i,
                        call_offset=offset, direct=entry)
            paths.append(path)
            u8 = entry
            if i >= 6:
                assigned = []
                for pos, k, _, symbol in refs:
                    if k == 2:
                        loc, (ref,) = obj.get(symbol)
                        file, empty = obj.get(ref[3])
                        check(len(loc) == 24 and loc[16:] == read(location+16, 8) and ref[:3] == (0, 1, 0)
                              and not empty and file.rstrip(b"\0").endswith(
                                  b"/serde_core-1.0.229/src/de/value.rs"), "source location")
                        assigned.append(("location", location))
                    elif k == 9:
                        (role,) = [m for m in GOT if m in symbol]
                        assigned.append((role, GOT[role][0]))
                    else:
                        check(k == 4 and i not in NUMERIC, "unexpected call")
                        u8 = edge(body(entry), entry, pos)
                        assigned.append(("byte", u8))
                verify(entry, "seed", code, refs, assigned)
                if i in NUMERIC:
                    continue
                (name,) = [n for _, k, _, n in refs if k == 4]
                (saved,) = [n for _, k, _, n in old.get(saved)[1] if k == 4]
                code, refs = obj.get(name)
            oldcode, oldrefs = old.get(saved)
            check(code == oldcode and [r[1] for r in refs] == [2, 9, 2, 2, 4], "byte reader")
            table = edge(body(u8), u8, refs[0][0])
            check(read(table, 32) == HEADER and table+24 in dyn
                  and all(table+n not in dyn for n in (0, 8, 16)), "native Expected table")
            fmtva = dyn[table+24]
            fmt, fref, literal = obj.formatter(refs[0][3])
            before, _, prior_literal = old.formatter(oldrefs[0][3])
            fmtbody = body(fmtva)
            litva = edge(fmtbody, fmtva, fref[0])
            check(read(litva, len(literal)) == literal, ("literal", i))
            check(literals.setdefault(litva, keep(literal)) == digest(literal), "literal")
            for here, label in [(refs[2][3], "Expected"), (refs[4][3], "custom")]:
                check(label in here, ("role", label))
            pattern, norefs = obj.get(refs[3][3])
            check(len(pattern) == 30 and not norefs and pattern == read(0x44F07A, 30), "format string")
            verify(u8, "byte", code, refs, [
                ("vtable", table), ("Unexpected", GOT["Unexpected"][0]),
                ("Expected", expected), ("invalid_type", 0x44F07A), ("custom", custom)])
            verify(expected, "expected_display", *obj.get(refs[2][3]), [])
            verify(custom, "error_custom", *obj.get(refs[4][3]),
                   [(role, GOT[role][0]) for role in ("format_inner", "_rjem_je_malloc", "memcpy", "handle_error")])
            fields = verify(fmtva, "expected_fmt", fmt, [fref], [("literal", litva)])
            oldcmp = compare(before, fmtbody, fields)
            check(oldcmp["non_relocation_difference_offsets"] == ([19] if i in MAPS else []), "control")
            if i in MAPS:
                check(prior_literal == b"a map" and literal == MAP_TEXT, "map correction")
                controls["old_map_length"] += 1
            else:
                check(literal == prior_literal, "other message changed")
            path.update(byte=u8, vtable=table, fmt=fmtva, literal=litva, message=literal.decode(),
                        prior_fmt=keep(before), prior_message=prior_literal.decode(), prior_comparison=oldcmp)
            check(not compare(fmt, fmtbody, [])["relocation_qualified"], "unplaced")
            controls["omit_pc32"] += 1
            for index in range(len(fmt)):
                if index in range(14, 18):
                    continue
                altered = bytearray(fmt)
                altered[index] ^= 1
                check(not compare(altered, fmtbody, fields)["relocation_qualified"], "damaged fmt")
                controls["nonfield_byte"] += 1
            check(read(litva+1, len(literal)) != literal, "wrong literal")
            controls["shifted_literal"] += 1
            check(fmtva+1 not in frames, "wrong table pointer")
            damaged = bytearray(literal)
            damaged[-1] ^= 1
            check(read(litva, len(literal)) != damaged, "changed literal")
            controls["literal_last_byte"] += 1
            controls["shifted_expected_fmt"] += 1
    check(len(paths) == 118 and controls["old_map_length"] == 8 and controls["omit_pc32"] == 108, "counts")
    check(len(functions) == 232 and len(literals) == 41 and controls["corrupt_destination"] == 744, "totals")
    return bytes(blob), dict(target=DIGEST, parent_sha256=digest(obj.code), bodies_sha256=digest(blob),
                             ranges=pieces, controls=dict(controls), functions=list(functions.values()),
                             literals=literals, paths=paths)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("prior", type=Path)
    p.add_argument("build", type=Path)
    p.add_argument("--root", type=Path, default=HERE.parents[2])
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    bodies, proof = replay(args.root.resolve(), args.prior, args.build)
    for name, data in [("bodies.bin", bodies), ("records.json", (json.dumps(proof, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, "drift in " + name)
        print(digest(data), name)
    print("node", DIGEST, "controls", proof["controls"])
    for role in sorted({r["role"] for r in proof["functions"]}):
        records = [r["comparison"] for r in proof["functions"] if r["role"] == role]
        print(role, len(records), "raw", sum(r["raw_equal_bytes"] for r in records),
              "nonfield", sum(r["non_relocation_bytes"] for r in records),
              "placed", sum(r["bytes"] for r in records))
