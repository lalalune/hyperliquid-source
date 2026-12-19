"""Static RE-009 comparison for two #115 state writer copies whose value serializer is inlined.

The probe is the RE-009-node115-abci-state-writer-copies probe (crate fu: write_value<T: Serialize> with
track_caller, /dev/null skip, .rmp to rmp_serde::to_vec_named, else serde_json::to_vec_pretty, savep map_err
closures, ensure_parent, write_bytes) with two more instances in crate app: T = () and T = K, a four-variant unit
enum renamed lrch, vs, hb, hbm. The build helpers come from that packet's record.py. Nothing executes the node.
"""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
SIBLING = HERE.parent / "RE-009-node115-abci-state-writer-copies"
sys.path.insert(0, str(SIBLING))
import record as base
from record import LocalData, Target, compare, mutations, operands, require, sha

PROBE = HERE / "probe"
UNIT = 0x50DE300
ENUM = 0x50DDCC0
ENUM_SERIALIZE = 0x56183D0
SHARED = dict(base.SHARED, write_str=0x57CF860, finish_grow=0x5963650,
              rmp_closure=0x50DF400, json_closure=0x50DF4C0, serialize=ENUM_SERIALIZE)


def defined(paths):
    """Defined data symbols of all probe objects: name -> (object, section index, value)."""
    out = {}
    for path in paths:
        obj = LocalData(path.read_bytes())
        strings = obj.read(obj.links(obj.symtab)[0])
        for off, info, _, idx, value, size in obj.symbols:
            if off and 0 < idx < len(obj.secs):
                out[strings[off:strings.index(0, off)].decode()] = (obj, idx, value)
    return out


def functions(paths, token):
    found = {}
    table = defined(paths)
    for path in paths:
        obj = LocalData(path.read_bytes())
        strings = obj.read(obj.links(obj.symtab)[0])

        def name_at(offset):
            return strings[offset:strings.index(0, offset)].decode()

        for off, info, _, idx, value, size in obj.symbols:
            if info & 15 != 2 or token not in name_at(off):
                continue
            name = name_at(off)
            require(value == 0 and size == obj.secs[idx]["size"], name)
            fields = []
            for i, section in enumerate(obj.secs):
                if section["type"] != 4 or obj.links(i) != (obj.symtab, idx):
                    continue
                for pos, rinfo, add in struct.iter_unpack("<QQq", obj.read(i)):
                    o, _, _, index, val, _ = obj.symbols[rinfo >> 32]
                    ref = name_at(o) if o else obj.secs[index]["name"]
                    data = None
                    if index == 0 and ref in table:
                        o2, i2, v2 = table[ref]
                        if o2.secs[i2]["name"].startswith(".rodata"):
                            data = (o2, i2, v2 + add + 4)
                    elif 0 < index < len(obj.secs) and obj.secs[index]["name"].startswith(".rodata"):
                        data = (obj, index, val + add + 4)
                    fields.append((dict(offset=pos, width=4, kind=rinfo & 0xFFFFFFFF, addend=add), ref, data))
            found[name] = (name, obj.read(idx), sorted(fields, key=lambda f: f[0]["offset"]))
    return list(found.values())


def classify(ref):
    table = (("Components", "Components"), ("eq_ignore_ascii_case", "eq_ignore_ascii_case"),
             ("_rjem_malloc", "_rjem_malloc"), ("ensure_parent", "ensure_parent"),
             ("write_bytes", "write_bytes"), ("_rjem_sdallocx", "_rjem_sdallocx"),
             ("handle_error", "handle_error"), ("_Unwind_Resume", "_Unwind_Resume"),
             ("write_str", "write_str"), ("finish_grow", "finish_grow"),
             ("Serialize$u20$for$u20$app..K$GT$9serialize", "serialize"))
    for token, key in table:
        if token in ref:
            return key
    return None


def table_cases(obj, index, pos):
    """Function offsets of the four case labels of a PC32 jump table at pos in .rodata section index."""
    cases = {}
    for i, section in enumerate(obj.secs):
        if section["type"] != 4 or obj.links(i)[1] != index:
            continue
        for at, rinfo, add in struct.iter_unpack("<QQq", obj.read(i)):
            if pos <= at < pos + 16:
                require(rinfo & 0xFFFFFFFF == 2, "jump table entry kind")
                cases[(at - pos) // 4] = add - (at - pos)
    require(sorted(cases) == [0, 1, 2, 3], "jump table entries")
    return [cases[i] for i in range(4)]


def bind(target, start, body, fields, closures):
    native = target.body(start)
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r["offset"] for r, _, _ in fields}, "relocation offsets %x" % start)
    rows = []
    for r, ref, data in fields:
        inst, va = decoded[r["offset"]]
        if r["kind"] == 9:
            va = target.relative[va]
        row = dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), source_symbol=ref,
                   destination=hex(va))
        key = classify(ref)
        if key is None and "closure" in ref:
            key = closures[ref.replace(".text.unlikely.", "")]
        if key is not None:
            require(va == SHARED[key], row)
            row["binding"] = key
        elif data is not None and ref.startswith(".rodata._ZN2fu11write_value"):
            node_cases = [va + e - start for e in struct.unpack("<4i", target.read(va, 16))]
            mine = table_cases(*data)
            require(node_cases == mine, row)
            row["jump_table_case_offsets"] = [hex(c) for c in mine]
            row["binding"] = "jump_table"
        elif data is not None:
            obj, index, pos = data
            text = None
            for want in (b"lrch", b"hbm", b"rmp", b"vs", b"hb", b"  "):
                if obj.read(index)[pos:pos + len(want)] == want and target.read(va, len(want)) == want:
                    text = want.decode()
                    break
            require(text is not None, row)
            row["rodata"] = text
            row["binding"] = "rodata"
        else:
            require(False, row)
        rows.append(row)
    return rows


def closure_kinds(paths):
    kinds = {}
    for name, _, fields in base.functions(paths, base.CLOSURE_TOKEN):
        tags = {"rmp_closure" for _, ref in fields if "rmp_serde" in ref}
        tags |= {"json_closure" for _, ref in fields if "serde_json" in ref}
        require(len(tags) == 1, name)
        kinds[name] = tags.pop()
    return kinds


def writers(paths):
    out = {}
    for name, body, fields in functions(paths, base.WRITER_TOKEN):
        out.setdefault(len(body), []).append((name, body, fields))
    return out


def qualifies(target, start, body, fields, kinds):
    native = target.body(start)
    if len(native) != len(body):
        return False
    if not compare(body, native, [r for r, _, _ in fields])["relocation_qualified"]:
        return False
    try:
        bind(target, start, body, fields, kinds)
    except (AssertionError, RuntimeError, SystemExit, ValueError, KeyError):
        return False
    return True


CONTROLS = {
    "K variants in another order (vs first)": (
        "rename = \"lrch\")]\n    Lrch,\n    \x23[serde(rename = \"vs\")]\n    Vs,\n",
        "rename = \"vs\")]\n    Vs,\n    \x23[serde(rename = \"lrch\")]\n    Lrch,\n"),
    "case-sensitive extension e == rmp": ("e.eq_ignore_ascii_case(\"rmp\")", "e == \"rmp\""),
    "rmp_serde::to_vec (compact, not named)": ("rmp_serde::to_vec_named(value)", "rmp_serde::to_vec(value)"),
}


def controls(out, target):
    import shutil
    rows = []
    for n, (label, (old, new)) in enumerate(CONTROLS.items()):
        probe = out / ("control%d" % n)
        shutil.rmtree(probe, ignore_errors=True)
        shutil.copytree(PROBE, probe)
        hit = False
        for rel in ("fu/src/lib.rs", "app/src/main.rs"):
            f = probe / rel
            text = f.read_text()
            if old in text:
                f.write_text(text.replace(old, new))
                hit = True
        require(hit, label)
        paths = base.build(probe, 16, probe)
        kinds = closure_kinds(paths)
        found = writers(paths)
        qual = {hex(s): any(qualifies(target, s, b, f, kinds) for _, b, f in found.get(len(target.body(s)), []))
                for s in (UNIT, ENUM)}
        print("control", label, sorted(found), qual)
        rows.append(dict(control=label, writer_sizes=sorted(found), qualified=qual))
    return rows


def audit(out, write):
    target = Target()
    print("node 115", sha(target.data))
    paths = base.build(out, 16, PROBE)
    kinds = closure_kinds(paths)
    found = writers(paths)
    print("writer sizes", sorted(found))
    blob = b""
    records = []
    for role, start in (("unit_writer", UNIT), ("enum_writer", ENUM)):
        size = len(target.body(start))
        (name, body, fields), = found[size]
        relocs = [r for r, _, _ in fields]
        native = target.body(start)
        comparison = compare(body, native, relocs)
        require(comparison["relocation_qualified"], hex(start))
        mutations(target, start, body, native, relocs)
        links = bind(target, start, body, fields, kinds)
        print(hex(start), role, size, {k: v for k, v in comparison.items() if not isinstance(v, list)})
        for row in links:
            print("  %4d kind %d %-22s %s %s" % (row["offset"], row["kind"], row["binding"], row["destination"],
                                                 row.get("rodata", row.get("jump_table_case_offsets", ""))))
        sites = [dict(site=hex(s), caller_location=base.location_before(target, s)) for s in base.call_sites(target, start)]
        print("  call sites", sites)
        records.append(dict(role=role, symbol=name, start=start, end=start + size, target_body_sha256=sha(native),
                            source_offset=len(blob), source_length=size, source_body_sha256=sha(body),
                            relocations=relocs, comparison=comparison, links=links, call_sites=sites))
        blob += body
    census = {}
    for rec in records:
        (name, body, fields), = found[rec["source_length"]]
        census[rec["role"]] = base.census(target, len(body), body, [r for r, _, _ in fields])
        print("census", rec["role"], census[rec["role"]])
    serializers = [(n, len(b)) for n, b, _ in base.functions(paths, "app..K$GT$9serialize")]
    unmatched = dict(start=hex(ENUM_SERIALIZE), native_bytes=len(target.body(ENUM_SERIALIZE)),
                     probe_bodies=[dict(symbol=n, bytes=z) for n, z in serializers])
    print("unmatched K serialize", unmatched)
    negatives = controls(out, target)
    result = dict(target_sha256=sha(target.data), records=records, census=census,
                  unmatched_serializer=unmatched, controls=negatives)
    for fname, data in (("bodies.bin", blob), ("compiled.json", (json.dumps(result, indent=2) + "\n").encode())):
        path = HERE / fname
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, fname)
        print(fname, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
