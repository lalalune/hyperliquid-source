"""RE-005 #3912. Two exchange sub-builder checks and the four order preparation callers."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u
from byte_progress import compare

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# start -> Exchange.clearinghouses, user_known, consumer, spot prep and perp prep.
PAIRS = {
    0x59352A0: (0x1330, 0x55FF610, 0x55650B0, 0x5932490, 0x59316A0),
    0x5935530: (0x7C0, 0x55FF7C0, 0x5561980, 0x592FD30, 0x59308B0),
}
LENGTH = 645
OFFSETS = (89, 150, 193, 212, 487, 583, 627, 635, 641)
ROLES = ("insert", "error_drop", "insert", "user_known", "dying_next", "dying_next",
         "set_drop", "_Unwind_Resume", "panic_in_cleanup")
MARKERS = {
    "insert": ("btree3map", "6insert"),
    "error_drop": ("drop_in_place", "builders..model..Error"),
    "user_known": ("builders..types..Exchange", "10user_known"),
    "dying_next": ("btree3map", "10dying_next"),
    "set_drop": ("drop_in_place", "BTreeSet", "primitive_types..H160"),
    "_Unwind_Resume": ("_Unwind_Resume",),
    "panic_in_cleanup": ("panicking", "panic_in_cleanup"),
}
SITES = [[83, 10, 616, 0], [146, 70, 618, 0], [216, 405, 0, 0],
         [621, 10, 639, 1], [631, 14, 0, 0]]


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def digest(data):
    return sha256(data).hexdigest()


def as_json(value):
    return json.loads(json.dumps(value, default=lambda x: x.hex()))


def frame(info):
    return as_json({k: info[k] for k in (*u.FIELDS, "sites", "filters")})


def body(node, a, size=None):
    length = node.fdes[a]["end"] - a
    require(size is None or length == size, f"FDE extent at {a:#x}")
    result = node.body(a, length)
    require(len(result) == length, "target body truncated")
    return result


def pc(code, a, offset):
    return a + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def call(code, a, site, expected):
    require(code[site] == 0xE8 and pc(code, a, site + 1) == expected,
            f"call at {a+site:#x} should reach {expected:#x}")
    return {"site": a + site, "to": expected, "hex": code[site:site+5].hex()}


def incoming(node, a):
    """Resolve the spot/perp decision and both callers, independently of the registration map."""
    layout, _, consumer, spot, perp = PAIRS[a]
    c = body(node, consumer, 0x3723)
    require(c[47:75] == bytes.fromhex("8b40203d00e1f5050f92c1055052feff3d6079feff0f92c084c10f84"),
            "first asset split")
    paths = []
    for is_spot, prep, branch, length, site in [
            (True, spot, 0x5CA, 2935, 2236), (False, perp, 0xD1, 3557, 1954)]:
        outer = call(c, consumer, branch, prep)
        require(c[branch+5:branch+15] == bytes.fromhex("6681bc2480000000a201"),
                "consumer result tag")
        b = body(node, prep, length)
        delta = layout - 0x7C0
        cfg = 31 if is_spot else 28
        require(b[cfg:cfg+3] == bytes.fromhex("0f1081") and
                struct.unpack_from("<I", b, cfg+3)[0] == 0x3858 + delta, "configuration layout")
        owner = 2259 if is_spot else 1977
        require(b[owner:owner+3] == bytes.fromhex("488db8") and
                struct.unpack_from("<I", b, owner+3)[0] == 0x888 + delta, "approval layout")
        require(b[120 if is_spot else 119:124 if is_spot else 123] == bytes.fromhex("486bc338"),
                "56-byte input row")
        if is_spot:
            require(b[1851:1868] == bytes.fromhex("4981fee80300000f864201000066bd3a01"), "spot fee")
            require(b[site-18:site] == bytes.fromhex("488d7c2470488d7424204889ea4c8b442410"),
                    "spot share arguments")
            check = "0fb76c247081fda201000075"
            row, collect, priority = (0x517AF50, 0x50F9BC0, 0x556D6C0) if not delta else (
                0x517C040, 0x50F90B0, 0x556D6C0)
        else:
            require(b[1882:1892] == bytes.fromhex("4983fe64760966bb3a01"), "perp fee")
            require(b[site-23:site] == bytes.fromhex("488d7c2440488d742420488b9424b00000004c8b442408"),
                    "perp share arguments")
            check = "0fb75c244081fba201000075"
            row, collect, priority = (0x517A670, 0x5BA3380, 0x556DAA0) if not delta else (
                0x517B760, 0x5B8B260, 0x556DF00)
        require(b[site+5:site+17] == bytes.fromhex(check), "validator result tag")
        calls = [call(b, prep, site, a), call(b, prep, site+38, 0x4EF43A0),
                 call(b, prep, site+76, 0x4DC0460), call(b, prep, 152 if is_spot else 151, 0x3BF0630),
                 call(b, prep, 527 if is_spot else 540, row),
                 call(b, prep, 2056 if is_spot else 2428, collect),
                 call(b, prep, 2115 if is_spot else 2486, priority)]
        paths.append(dict(market="spot" if is_spot else "perp", start=prep, end=prep+length,
                          sha256=digest(b), fee_cap=1000 if is_spot else 100, config=0x3858+delta,
                          approvals=0x888+delta, incoming=outer, calls=calls,
                          unwind=frame(node.frame(prep))))
    return dict(consumer=consumer, end=consumer+len(c), sha256=digest(c), paths=paths)


def lookup_layout(code):
    require(code[21:24] == b"\x4c\x03\xbf" and code[28:31] == b"\x4c\x69\xa7", "lookup loads")
    base = struct.unpack_from("<I", code, 24)[0] - 8
    require(struct.unpack_from("<II", code, 31) == (base+16, 0x510) and
            bytes.fromhex("4981c6f0030000") in code, "clearinghouse length, stride and spot index")
    return base


def lookup_target(node, a):
    layout, dest, *_ = PAIRS[a]
    b = body(node, dest, 423)
    require(b[20:23] == bytes.fromhex("488b87") and struct.unpack_from("<I", b, 23)[0] == layout+16
            and b[36:39] == bytes.fromhex("4c8ba3") and struct.unpack_from("<I", b, 39)[0] == layout+8
            and b[43:50] == bytes.fromhex("4c69e810050000"), "target lookup layout")
    return [call(b, dest, offset, target) for offset, target in
            [(83, 0x4717440), (128, 0x3EE6740), (349, 0x4717440), (397, 0x3EE69C0)]]


def imports(node):
    plt = 0x63F0A50
    p = node._offset(".plt", plt)
    code = node.data[p:p+6]
    require(code[:2] == b"\xff\x25" and pc(code, plt, 2) == 0x64EE178, "unwind PLT")
    s = node.secs[".rela.plt"]
    relas = struct.iter_unpack("<QQq", node.data[s["offset"]:s["offset"]+s["size"]])
    entries = [(info, addend) for slot, info, addend in relas if slot == 0x64EE178]
    (info, addend), = entries
    dyn = list(node._symtab(".dynsym", ".dynstr"))
    require(info & 0xFFFFFFFF == 7 and addend == 0 and dyn[info >> 32][0] == "_Unwind_Resume",
            "unwind JUMP_SLOT")
    require(node.slots.get(0x64DF4C0) == "0x1680cab", "panic GOT")
    return dict(resume=dict(plt=plt, slot=0x64EE178, name="_Unwind_Resume", code=code.hex()),
                panic=dict(slot=0x64DF4C0, address=0x1680CAB,
                           target_sha256=digest(body(node, 0x1680CAB, 20))))


def targets(a):
    return (0x51D3200, 0x5951270, 0x51D3200, PAIRS[a][1], 0x51DC470,
            0x51DC470, 0x5242510, 0x63F0A50, 0x64DF4C0)


def check_body(a, compiled, fields, symbols, target):
    require(len(compiled) == len(target) == LENGTH, "validator extent")
    require(len(fields) == len(symbols) == len(OFFSETS), "relocation count")
    for offset, role, expected, field, symbol in zip(OFFSETS, ROLES, targets(a), fields, symbols):
        kind = 9 if offset == 641 else 4
        require(field == dict(offset=offset, width=4, kind=kind, addend=-4), "unexpected relocation")
        require(all(part in symbol for part in MARKERS[role]), f"wrong callee {role}")
        op = b"\xff\x15" if kind == 9 else b"\xe8"
        require(compiled[offset-len(op):offset] == op and compiled[offset:offset+4] == bytes(4),
                "nonempty unlinked operand or wrong opcode")
        require(pc(target, a, offset) == expected, f"redirected {role} at {a+offset:#x}")
    require(symbols[0] == symbols[2] and symbols[4] == symbols[5], "shared callees")
    result = compare(compiled, target, fields)
    require(result["relocation_qualified"], "mismatch outside relocation fields")
    return result


def objects(directory):
    """Read the original symbol extents and relocation records in every compiler object."""
    funcs = {}
    paths = sorted(directory.glob("builders.builders.*-cgu.*.rcgu.o"))
    require(len(paths) == 3, "expected three CGUs in a clean build")
    for path in paths:
        obj = u.Object(path.read_bytes())
        for names, section, start, size in obj.functions():
            for name in names:
                funcs.setdefault(name, []).append((obj, section, start, size))
    return funcs


def extract(funcs, name):
    (obj, section, start, size), = funcs[name]
    code, spans = obj.body(section, start, size)
    fields, symbols = [], []
    for loc, (kind, index, addend) in sorted(obj.relocations(section).items()):
        if start <= loc < start + size:
            require(kind in (4, 9) and addend == -4, "unexpected x86-64 call relocation")
            fields.append(dict(offset=loc-start, width=4, kind=kind, addend=addend))
            symbols.append(obj.symbol(index))
    require(spans == tuple((r["offset"], 4) for r in fields), "object relocation widths")
    return code, fields, symbols


def direct(node, funcs, name):
    b, fields, symbols = extract(funcs, name)
    (obj, section, start, size), = funcs[name]
    require(size == LENGTH and len(symbols) == 9, "unexpected compiled extent")
    lookup = extract(funcs, symbols[3])[0]
    layout = lookup_layout(lookup)
    a, = [addr for addr, pair in PAIRS.items() if pair[0] == layout]
    wrapper = "4wide" if layout == 0x1330 else "6simple"
    root, = [n for n in funcs if n.startswith("_ZN8builders6shares" + wrapper + "17h")]
    stub, rela, callee = extract(funcs, root)
    require(stub == bytes.fromhex("534889fbe8000000004889d85bc3") and
            rela == [dict(offset=5, width=4, kind=4, addend=-4)] and callee == [name],
            "root to validator symbol")
    target = body(node, a, LENGTH)
    comparison = check_body(a, b, fields, symbols, target)
    result = dict(start=a, end=a+size, symbol=name, section=obj.section_name(section),
                  layout=layout, root_symbol=root, root_callee=name, root_code=stub.hex(),
                  root_relocations=rela, source_body_sha256=digest(b), target_body_sha256=digest(target),
                  comparison=comparison, relocations=fields, symbols=symbols,
                  source_frame=frame(obj.frame(section, start)), target_frame=frame(node.frame(a)),
                  callers=incoming(node, a), lookup_source=lookup.hex(), lookup_calls=lookup_target(node, a))
    refs = {}
    for role, sym, dest in zip(ROLES, symbols, targets(a)):
        if role in refs or role in ("_Unwind_Resume", "panic_in_cleanup"):
            continue
        (unit, sec, off, length), = funcs[sym]
        compiled, _ = unit.body(sec, off, length)
        actual = body(node, dest)
        entry = dict(start=dest, target_bytes=len(actual), sha256=digest(actual),
                     source_bytes=len(compiled), source_sha256=digest(compiled))
        if role == "set_drop":
            compiled, fixups, edges = extract(funcs, sym)
            require(edges == [symbols[4]], "destructor tree walk")
            entry["relocations"] = fixups
            entry["source"] = compiled.hex()
            entry["comparison"] = compare(compiled, actual, fixups)
            entry["callee"] = call(actual, dest, 118, 0x51DC470)
        refs[role] = entry
    result["helpers"] = refs
    return b, result


def control(funcs, name):
    code, fields, symbols = extract(funcs, name)
    require(len(code) == 690 and len(fields) == 11 and sum("dying_next" in x for x in symbols) == 4,
            "rotation control no longer separates the first iteration")
    (obj, section, start, _), = funcs[name]
    return dict(length=len(code), source_sha256=digest(code), body=code.hex(),
                frame=frame(obj.frame(section, start)), relocations=fields, symbols=symbols)


def build(node, directory):
    yes, no = (objects(directory / mode) for mode in ("positive", "rotated"))
    names = sorted(n for n in yes if n.startswith("_ZN8builders6shares8validate17h"))
    require(len(names) == 2, "two independent validate instantiations")
    pairs = [direct(node, yes, name) for name in names]
    data, records = bytearray(), []
    for code, row in sorted(pairs, key=lambda item: item[1]["start"]):
        row["source_offset"] = len(data)
        row["rotation_control"] = control(no, row["symbol"])
        records.append(row)
        data.extend(code)
    lookups = {r["symbols"][3]: r["helpers"]["user_known"]["source_sha256"] for r in records}
    return bytes(data), dict(target_sha256=SHA, component="exchange", records=records, lookups=lookups,
                             imports=imports(node), bodies_sha256=digest(data))


def replay(node, data, doc):
    require(doc["target_sha256"] == SHA == u.SHA256 and doc["component"] == "exchange", "ownership")
    require(doc["imports"] == imports(node), "dynamic references")
    require(len(data) == LENGTH*2 and digest(data) == doc["bodies_sha256"], "body archive")
    records = doc["records"]
    require([r["start"] for r in records] == list(PAIRS), "coverage")
    require(len({r["symbol"] for r in records}) == len({r["section"] for r in records}) == 2,
            "distinct compiler functions")
    for i, row in enumerate(records):
        a = row["start"]
        require(row["end"] == a+LENGTH and row["source_offset"] == i*LENGTH, "window bounds")
        code = data[i*LENGTH:(i+1)*LENGTH]
        target = body(node, a, LENGTH)
        require(digest(code) == row["source_body_sha256"] and digest(target) == row["target_body_sha256"],
                "body hashes")
        root = "4wide" if PAIRS[a][0] == 0x1330 else "6simple"
        require(row["root_symbol"].startswith("_ZN8builders6shares" + root + "17h") and
                row["root_callee"] == row["symbol"] and row["root_code"] == "534889fbe8000000004889d85bc3" and
                row["root_relocations"] == [dict(offset=5, width=4, kind=4, addend=-4)], "concrete root")
        require(row["section"] == ".text." + row["symbol"] and "shares8validate" in row["symbol"],
                "validator symbol")
        stats = check_body(a, code, row["relocations"], row["symbols"], target)
        require(stats == row["comparison"], "raw comparison")
        require(row["source_frame"] == row["target_frame"] == frame(node.frame(a)) and
                row["target_frame"]["sites"] == SITES, "CIE, CFI, personality or LSDA")
        require(row["callers"] == incoming(node, a) and row["lookup_calls"] == lookup_target(node, a),
                "order callers or lookup")
        lookup = bytes.fromhex(row["lookup_source"])
        require(lookup_layout(lookup) == row["layout"] == PAIRS[a][0], "wrong layout")
        for role, dest in zip(ROLES[:7], targets(a)):
            h = row["helpers"][role]
            require(h["start"] == dest and h["sha256"] == digest(body(node, dest, h["target_bytes"])),
                    "callee extent or digest")
        require(row["helpers"]["user_known"]["source_sha256"] == digest(lookup)
                == doc["lookups"].get(row["symbols"][3]), "lookup digest")
        h = row["helpers"]["set_drop"]
        source = bytes.fromhex(h["source"])
        actual = body(node, h["start"], 139)
        require(h["source_sha256"] == digest(source) and
                h["comparison"] == compare(source, actual, h["relocations"]) and
                h["comparison"]["relocation_qualified"] and h["callee"] == call(actual, h["start"], 118, 0x51DC470),
                "set destruction")
        negative = row["rotation_control"]
        rotated = bytes.fromhex(negative["body"])
        require(len(rotated) == negative["length"] == 690 and negative["source_sha256"] == digest(rotated)
                and len(negative["relocations"]) == 11 and sum("dying_next" in x for x in negative["symbols"]) == 4
                and negative["frame"]["range"] == 690 and negative["frame"]["sites"] != SITES, "control extent")
        print(f"{a:#x}..{a+LENGTH:#x} raw {stats['raw_equal_bytes']}/{LENGTH} "
              f"fixed {stats['equal_non_relocation_bytes']}/{stats['non_relocation_bytes']} "
              f"RELA {len(row['relocations'])} CFI, personality and {len(SITES)} LSDA sites agree")
        print(f"  Exchange +{row['layout']:#x}, lookup {PAIRS[a][1]:#x}, rotated {len(rotated)} bytes")
        for rec in row["callers"]["paths"]:
            print(f"  {rec['market']} {rec['start']:#x} fee cap {rec['fee_cap']}, shares {rec['calls'][0]['site']:#x}")
    require(len(doc["lookups"]) == 2 and
            [i for i, (x, y) in enumerate(zip(records[0]["symbols"], records[1]["symbols"])) if x != y] == [3],
            "only the user lookup changes between compiled specializations")


def candidate(doc):
    windows = []
    for i, r in enumerate(doc["records"]):
        a = r["start"]
        windows.append(dict(
            id=f"node115-i3912-sub-builder-shares-{a:x}", component="exchange", target="node115",
            label=f"Order sub-builder shares and recipient membership, Exchange clearinghouses +{r['layout']:#x}",
            start=a, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source_kind="first-party clean-room rebuild",
            boundary_basis="Complete node #115 .text FDE and equal-size Rust STT_FUNC with CFI and LSDA",
            source=dict(path=REL+"/bodies.bin", encoding="binary", offset=r["source_offset"],
                        body_sha256=r["source_body_sha256"]),
            evidence=REL+"/records.json",
            relocations=dict(path=REL+"/records.json", pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={
        REL+"/"+f: digest((HERE/f).read_bytes()) for f in ("bodies.bin", "records.json")})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--candidate", type=Path)
    args = parser.parse_args()
    node = u.load_target()
    require(SHA == u.SHA256, "wrong node")
    if args.write:
        require(args.builds, "two fresh builds needed")
    if args.builds:
        a, b = args.builds
        require(a.resolve() != b.resolve(), "independent outputs")
        fresh = build(node, a)
        require(fresh == build(node, b), "two builds differ")
        print("Independent object builds agree on both code bodies, symbols, RELAs, frames and controls")
        if args.write:
            replay(node, *fresh)
            (HERE/"bodies.bin").write_bytes(fresh[0])
            (HERE/"records.json").write_text(json.dumps(fresh[1], indent=2)+"\n")
    data = (HERE/"bodies.bin").read_bytes()
    doc = json.loads((HERE/"records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
    if args.builds:
        require(fresh == (data, doc), "stored evidence diverges from rebuild")
    replay(node, data, doc)
    if args.candidate:
        args.candidate.write_text(json.dumps(candidate(doc), indent=2)+"\n")


if __name__ == "__main__":
    main()
