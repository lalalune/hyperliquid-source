"""Static caller comparisons for the four exchange preparation FDEs. No parent credit."""
import argparse
import json
from pathlib import Path
import runpy
import struct
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
v = SimpleNamespace(**runpy.run_path(str(HERE / "verify.py")))
require, u = v.require, v.u

# Market, extra state bytes, row conversion, cost collector, required stake, share validator.
PREP = {
    0x592FD30: ("spot", 0, 0x517AF50, 0x50F9BC0, 0x556D6C0, 0x5935530),
    0x59308B0: ("perp", 0, 0x517A670, 0x5BA3380, 0x556DAA0, 0x5935530),
    0x59316A0: ("perp", 0xB70, 0x517B760, 0x5B8B260, 0x556DF00, 0x59352A0),
    0x5932490: ("spot", 0xB70, 0x517C040, 0x50F90B0, 0x556D6C0, 0x59352A0),
}
GOT = {
    0x64E8130: 0x5962AF0, 0x64DF4A0: 0x635DE30, 0x64E8118: 0x366AF60,
    0x64E7F08: 0x3C3B8E0, 0x64DF620: 0x1680CBF, 0x64DF4C0: 0x1680CAB,
    0x64DF498: 0x141E264,
}
LITERALS = {0x938214: b"Placing trigger orders", 0x93822A: b"TP/SL"}
TABLE = {0x59308B0: 0x936FFC, 0x59316A0: 0x93700C}
CASE_TARGETS = [1069, 2700, 2727, 1069]
# These are *only* callee checks. Field offsets come from the matching objects.
HELPERS = {
    0x5962AF0: ("prep", "8grow_one17h", 100,
                [(54, 4, "11finish_grow17h", 0x5963650), (96, 9, "12handle_error", 0x64DF498)]),
    0x4DC0460: ("prep", "6l1_map18L1Map", 292,
                [(59, 9, "memcmp", 0x64DFB50), (220, 4, "16binary_search_by17h", 0x57F54E0)]),
    0x57F54E0: ("prep", "16binary_search_by17h", 459,
                [(x, 9, "memcmp", 0x64DFB50) for x in (68, 180, 264, 369, 412)]),
    0x5946910: ("one-cgu", "Batch$LT$builders..Prepared", 60,
                [(x, 9, "_rjem_sdallocx", 0x64DF4A0) for x in (28, 54)]),
}


def read(node, section, a, length):
    i = node._offset(section, a)
    node._offset(section, a + length - 1)
    return node.data[i:i + length]


def data_links(node, start, raw):
    if start not in TABLE:
        for addr, literal in LITERALS.items():
            require(read(node, ".rodata", addr, len(literal)) == literal, "spot literal")
        return {"unsupported": [x.decode() for x in LITERALS.values()]}
    addr = TABLE[start]
    targets = [addr + offset - start for offset in struct.unpack("<4i", read(node, ".rodata", addr, 16))]
    require(targets == CASE_TARGETS and raw[1069:1073] == bytes.fromhex("488b8424")
            and raw[2700:2705] == bytes.fromhex("41807f1902")
            and raw[2727:2732] == bytes.fromhex("410fb64730"), "group entries")
    pointer = 0x6493B30
    _, length, line, column = struct.unpack("<QQII", read(node, ".data.rel.ro", pointer, 24))
    path = read(node, ".rodata", 0x449CA9, length)
    require(node.slots[pointer] == "0x449ca9" and (length, line, column) == (57, 762, 26)
            and path.endswith(b"/z_vendor/indexmap/src/map.rs"), "alias panic location")
    return dict(group_cases=targets, panic_file_sha256=v.digest(path), line=line, column=column)


def targets(node, a, b):
    """Follow every direct call, indirect call, and RIP-relative data reference in the four FDEs."""
    market, extra, row, collector, stake, shares = PREP[a]
    spot = market == "spot"
    if spot:
        direct = {152: 0x3BF0630, 527: row, 2056: collector, 2115: stake, 2236: shares,
                  2274: 0x4EF43A0, 2312: 0x4DC0460, 2721: 0x5946910}
        got = {622: 0x64E8130, 1770: 0x64E8118, 1936: 0x64E8118, 2162: 0x64E7F08}
        data = {1028: ("4c8d2d", 0x938214), 1390: ("4c8d2d", 0x93822A)}
        free = (770, 826, 1273, 1310, 1528, 1561, 2627, 2666, 2702, 2757, 2786, 2851, 2876, 2913)
        resume = (2729, 2795, 2860, 2930)
        alias, stake_at = 1738, 2147
    else:
        direct = {151: 0x3BF0630, 540: row, 1758: 0x4717440, 1774: 0x3ED25B0, 1954: shares,
                  1992: 0x4EF43A0, 2030: 0x4DC0460, 2232: 0x4717440, 2248: 0x3ED25B0,
                  2428: collector, 2486: stake, 3303: 0x50F0280, 3327: 0x5946910}
        got = {633: 0x64E8130, 2533: 0x64E7F08, 3250: 0x64DF620, 3310: 0x64DF4C0}
        data = {1053: ("488d0d", TABLE[a]), 3234: ("488d05", 0x6493B30)}
        free = (773, 834, 1361, 1401, 2938, 3084, 3117, 3174, 3278, 3364, 3393, 3467, 3495, 3532)
        resume = (3335, 3402, 3476, 3552)
        alias, stake_at = 1732, 2518
    require(b[alias:alias+3] == bytes.fromhex("488db0" if spot else "4c8db0")
            and struct.unpack_from("<I", b, alias+3)[0] == (0x3C58 if spot else 0x3CA0)+extra,
            "alias offset")
    require(b[stake_at:stake_at+3] == bytes.fromhex("4881c7")
            and struct.unpack_from("<I", b, stake_at+3)[0] == 0xD88+extra, "staking offset")
    direct.update(dict.fromkeys(resume, 0x63F0A50))
    got.update(dict.fromkeys(free, 0x64DF4A0))
    for off, dest in direct.items():
        v.call(b, a, off, dest)
    for off, slot in got.items():
        require(b[off:off+2] == b"\xff\x15" and v.pc(b, a, off+2) == slot
                and node.slots[slot] == hex(GOT[slot]), "unexpected GOT target")
    for off, (op, dest) in data.items():
        require(b[off:off+3] == bytes.fromhex(op) and v.pc(b, a, off+3) == dest, "data destination")
    return dict(direct=sorted(direct.items()), got=sorted(got.items()),
                data=sorted((k, dest) for k, (_, dest) in data.items()), detail=data_links(node, a, b))


def imports(node):
    base = v.imports(node)
    s = node.secs[".rela.dyn"]
    entries = struct.iter_unpack("<QQq", node.data[s["offset"]:s["offset"]+s["size"]])
    (info, addend), = [(i, d) for a, i, d in entries if a == 0x64DFB50]
    dyn = list(node._symtab(".dynsym", ".dynstr"))
    require(info & 0xFFFFFFFF == 6 and addend == 0 and dyn[info >> 32][0] == "memcmp",
            "memcmp GLOB_DAT")
    base["memcmp"] = 0x64DFB50
    base["got"] = [(slot, dst, v.digest(v.body(node, dst))) for slot, dst in sorted(GOT.items())]
    return base


def objects(directory):
    funcs = {}
    paths = sorted(directory.glob("builders.builders.*-cgu.*.rcgu.o"))
    require(paths, "missing Rust objects")
    for path in paths:
        obj = u.Object(path.read_bytes())
        for names, sec, off, size in obj.functions():
            for n in names:
                funcs.setdefault(n, []).append((obj, sec, off, size))
    return funcs


def source_data(obj, index, text):
    _, _, sec, start, _ = obj.syms[index]
    require(start == 0, "expected local data section base")
    raw, rel = obj.section(sec), obj.relocations(sec)
    if not rel:
        require(raw in LITERALS.values(), "compiler literal")
        return dict(text=raw.decode())
    if list(rel) == [0]:
        kind, pointer, add = rel[0]
        _, _, which, pos, _ = obj.syms[pointer]
        _, length, line, column = struct.unpack("<QQII", raw)
        path = obj.section(which)[pos+add:pos+add+length]
        require(kind == 1 and path == b"prepare.rs", "compiler bounds-check filename")
        return dict(panic_file=path.decode(), line=line, column=column)
    require(len(raw) == 16 and set(rel) == {0, 4, 8, 12}, "group table")
    branches = []
    for offset, (kind, label, add) in sorted(rel.items()):
        _, _, which, pos, _ = obj.syms[label]
        require(kind == 2 and which == text, "compiler group edge")
        branches.append(pos + add - offset)
    require(branches[0] == branches[3] and len(set(branches)) == 3, "grouping dispatch")
    return dict(group_cases=branches)


def parent_source(funcs, n):
    (obj, section, off, size), = funcs[n]
    raw, spans = obj.body(section, off, size)
    rels, details = [], []
    for pos, (k, i, add) in sorted(obj.relocations(section).items()):
        if off <= pos < off + size:
            require(k in (2, 4, 9) and add == -4, "source field type")
            rels.append(dict(offset=pos-off, width=4, kind=k, addend=add, symbol=obj.symbol(i)))
            if k == 2:
                details.append(source_data(obj, i, section))
    require(tuple((x["offset"], 4) for x in rels) == spans, "compiler RELA widths")
    spot = any("13required_spot17h" in x["symbol"] for x in rels)
    config = struct.unpack_from("<I", raw, 34 if spot else 31)[0]
    extra = config - 0x3858
    a, = [a for a, (market, delta, *_) in PREP.items() if (market == "spot") == spot and delta == extra]
    validator, = [r["symbol"] for r in rels if "8validate17h" in r["symbol"]]
    check, calls, names = v.extract(funcs, validator)
    (field, callee), = [(r, s) for r, s in zip(calls, names) if "10user_known" in s]
    lookup = v.extract(funcs, callee)[0]
    route = dict(validator=validator, validator_bytes=len(check), validator_sha256=v.digest(check),
                 lookup=callee, field=field, lookup_body=lookup.hex())
    return a, raw, dict(symbol=n, relocations=rels, data=details, source_frame=v.frame(obj.frame(section, off)),
                        validator_path=route)


def source_layout(a, raw, source):
    spot = PREP[a][0] == "spot"
    extra = PREP[a][1]
    fields = ((34, "0f1081", 0x3858), (1966, "488db8", 0x888), (1434, "488db0", 0x3C58),
              (1669, "4881c7", 0xD88)) if spot else (
        (31, "0f1081", 0x3858), (1833, "488dbb", 0x888), (1599, "488dbb", 0x3CA0),
        (2450, "4881c3", 0xD88))
    for offset, op, expected in fields:
        require(raw[offset-3:offset] == bytes.fromhex(op)
                and struct.unpack_from("<I", raw, offset)[0] == expected+extra, "source state layout")
    rels = source["relocations"]
    require(len(rels) == (34 if spot else 37), "source field count")
    for x in rels:
        k, i = x["kind"], x["offset"]
        require(k in (2, 4, 9) and x["width"] == 4 and x["addend"] == -4 and raw[i:i+4] == bytes(4)
                and (k != 4 or raw[i-1] == 0xE8) and (k != 9 or raw[i-2:i] == b"\xff\x15")
                and (k != 2 or raw[i-2] == 0x8D),
                "unmodified source field")
    require([r["offset"] for r in rels] == sorted(set(r["offset"] for r in rels)), "unique field order")
    required = ["11check_delay", "11convert_row", "8grow_one", "8validate", "6l1_map18L1Map",
                "8indexmap3map", "staking", "13required_spot" if spot else "13required_perp",
                "11try_process" if spot else "9from_iter"]
    symbols = [x["symbol"] for x in rels]
    for role in required:
        require(sum(role in s for s in symbols) == 1, role)
    route = source["validator_path"]
    lookup = bytes.fromhex(route["lookup_body"])
    require(route["validator"] in symbols and route["validator_bytes"] == 703
            and route["field"] == dict(offset=558, width=4, kind=4, addend=-4)
            and "10user_known" in route["lookup"] and len(lookup) == 163
            and lookup[19:22] == bytes.fromhex("488bbf") and lookup[26:29] == bytes.fromhex("4c69a3")
            and struct.unpack_from("<I", lookup, 22)[0] == 0x7C8 + extra
            and struct.unpack_from("<II", lookup, 29) == (0x7D0 + extra, 0x510), "nested user index")
    if spot:
        require(symbols.count("alias") == 2 and source["data"] ==
                [dict(text=x.decode()) for x in LITERALS.values()], "spot source links")
    else:
        cases, panic = source["data"]
        require(cases == dict(group_cases=[1983, 2630, 2660, 1983]) and panic["panic_file"] == "prepare.rs"
                and sum("10index_hash" in s for s in symbols) == 2
                and sum("AliasIndex6search" in s for s in symbols) == 2, "perpetual source links")


def compare_parent(node, a, raw, source):
    market, extra, *_ = PREP[a]
    target = v.body(node, a, 2935 if market == "spot" else 3557)
    source_layout(a, raw, source)
    require(len(raw) != len(target), "this packet must keep nonmatching parents uncredited")
    overlap = min(len(raw), len(target))
    equal = sum(x == y for x, y in zip(raw, target))
    first = next(i for i, (x, y) in enumerate(zip(raw, target)) if x != y)
    return dict(start=a, end=a+len(target), market=market, extra=extra,
                target_body_sha256=v.digest(target), source_body_sha256=v.digest(raw),
                source_bytes=len(raw), comparison="extent mismatch", overlap_bytes=overlap,
                raw_equal_in_overlap=equal, first_difference=first, credited_bytes=0,
                target_frame=v.frame(node.frame(a)), references=targets(node, a, target))


def check_helper(a, raw, target, fields, symbols):
    _, _, length, links = HELPERS[a]
    require(len(raw) == len(target) == length and len(symbols) == len(fields) == len(links),
            "callee extent or field count")
    for field, symbol, (offset, kind, role, dest) in zip(fields, symbols, links):
        match = symbol == role if role in ("memcmp", "_rjem_sdallocx") else role in symbol
        require(field == dict(offset=offset, width=4, kind=kind, addend=-4) and match
                and raw[offset:offset+4] == bytes(4), "callee symbol or field")
        require(v.pc(target, a, offset) == dest, "redirected callee operand")
    if a == 0x4DC0460:
        require(target[56:59] == b"\x4c\x8b\x2d" and target[129:132] == b"\x41\xff\xd5", "memcmp r13")
    if a == 0x57F54E0:
        require(target[177:180] == b"\x48\x8b\x2d" and target[223:225] == b"\xff\xd5", "memcmp rbp")
    comparison = v.compare(raw, target, fields)
    require(comparison["relocation_qualified"], "callee differs outside ELF fields")
    return comparison


def callee(node, ff, a, sym):
    raw, fields, symbols = v.extract(ff, sym)
    (o, sec, off, size), = ff[sym]
    target = v.body(node, a)
    comparison = check_helper(a, raw, target, fields, symbols)
    profile, role, _, links = HELPERS[a]
    require(role in sym, "callee identity")
    source_frame, target_frame = o.frame(sec, off), node.frame(a)
    cause = u.cause(source_frame, target_frame)
    require(cause in ("equal", "padding"), "unwind mismatch in called helper")
    rec = dict(start=a, end=a+size, profile=profile, symbol=sym, relocations=fields, symbols=symbols,
               destinations=[x[-1] for x in links], source_body_sha256=v.digest(raw),
               target_body_sha256=v.digest(target), comparison=comparison, credited_bytes=0,
               source_frame=v.frame(source_frame), target_frame=v.frame(target_frame), cfi=cause)
    return raw, rec


def compile_records(node, directory):
    ff = objects(directory / "prep")
    first = {n: parent_source(ff, n) for n in ff if n.startswith("_ZN8builders7prepare17h")}
    require(len(first) == 4, "preparation monomorphizations")
    data, parents, helpers = bytearray(), [], []
    for name, (a, raw, source) in sorted(first.items(), key=lambda x: x[1][0]):
        rec = compare_parent(node, a, raw, source)
        parents.append(dict(**rec, **source, source_offset=len(data)))
        data.extend(raw)
    one = objects(directory / "one-cgu")
    for a, (profile, match, _, _) in HELPERS.items():
        functions = ff if profile == "prep" else one
        symbol, = [n for n in functions if match in n]
        raw, rec = callee(node, functions, a, symbol)
        rec["source_offset"] = len(data)
        helpers.append(rec)
        data.extend(raw)
    drop_sym = helpers[-1]["symbol"]
    for p in parents:
        (o, sec, off, size), = one[p["symbol"]]
        raw, _ = o.body(sec, off, size)
        sites = [pos-off for pos, (k, i, d) in sorted(o.relocations(sec).items())
                 if off <= pos < off+size and k == 4 and d == -4 and o.symbol(i) == drop_sym]
        require(sites, "one-CGU prepared-batch destructor edge")
        p["other_build"] = dict(length=size, sha256=v.digest(raw), drop_fields=sites, drop_symbol=drop_sym)
    return bytes(data), v.as_json(dict(sha256=v.SHA, component="exchange", imports=imports(node),
                                       parents=parents, helpers=helpers))


def verify(node, data, doc):
    require(doc["sha256"] == v.SHA and doc["component"] == "exchange"
            and doc["imports"] == v.as_json(imports(node)), "caller target or imports")
    parents, helpers = doc["parents"], doc["helpers"]
    require([p["start"] for p in parents] == list(PREP) and [h["start"] for h in helpers] == list(HELPERS),
            "parent or callee coverage")
    require(len(set(p["symbol"] for p in parents)) == 4, "source roots")
    offset = 0
    share_symbols, frames = {}, {}
    for p in parents:
        a = p["start"]
        require(p["source_offset"] == offset, "overlapping source bodies")
        raw = data[offset:offset+p["source_bytes"]]
        rec = v.as_json(compare_parent(node, a, raw, p))
        require(all(p[k] == value for k, value in rec.items()), "incorrect preparation record")
        source_frame = p["source_frame"]
        table = bytes.fromhex(source_frame["lsda"])
        lsda = v.as_json(u.parse_lsda(table, 0, len(table), lambda *_: None))
        require(source_frame["range"] == len(raw) and len(source_frame["sites"]) ==
                len(p["target_frame"]["sites"]) and source_frame["lsda"] == lsda["raw"]
                and all(source_frame[x] == lsda[x] for x in ("types", "sites", "filters"))
                and all(source_frame[x] == p["target_frame"][x] for x in ("cie", "personality", "filters"))
                and frames.setdefault(p["market"], source_frame) == source_frame, "preparation unwind coverage")
        symbols = [field["symbol"] for field in p["relocations"]]
        require(helpers[0]["symbol"] in symbols and helpers[1]["symbol"] in symbols
                and p["other_build"]["drop_symbol"] == helpers[-1]["symbol"]
                and p["other_build"]["drop_fields"], "parent helper edges")
        shares, = [x for x in symbols if "8validate17h" in x]
        require(share_symbols.setdefault(p["extra"], shares) == shares, "share callee pair")
        offset += len(raw)
        print(f"{a:#x} {p['market']} {len(raw)}/{p['end']-a} bytes, {len(p['relocations'])} source "
              f"RELAs, {p['raw_equal_in_overlap']} equal at same offset, 0 credited")
    require(len(set(share_symbols.values())) == 2 and helpers[1]["symbols"][1] == helpers[2]["symbol"],
            "specialized validator and nested search")
    for h in helpers:
        a = h["start"]
        profile, match, length, links = HELPERS[a]
        raw, target = data[offset:offset+length], v.body(node, a)
        comparison = check_helper(a, raw, target, h["relocations"], h["symbols"])
        require(h["end"] == a+length and h["source_offset"] == offset and h["profile"] == profile
                and match in h["symbol"] and h["comparison"] == comparison
                and h["destinations"] == [x[-1] for x in links] and h["credited_bytes"] == 0
                and h["source_body_sha256"] == v.digest(raw) and h["target_body_sha256"] == v.digest(target),
                "callee record")
        target_frame = v.frame(node.frame(a))
        require(h["target_frame"] == target_frame, "callee target frame")
        source = h["source_frame"]
        padding = "padding" if a in (0x4DC0460, 0x57F54E0) else "equal"
        if padding == "padding":
            require(u.trimmed(bytes.fromhex(source["cfa"])) == u.trimmed(bytes.fromhex(target_frame["cfa"]))
                    and abs(len(source["cfa"]) - len(target_frame["cfa"])) == 8, "CFA padding")
        else:
            require(source == target_frame, "callee CFI")
        require(h["cfi"] == padding and dict(source, cfa=target_frame["cfa"]) == target_frame, "callee unwind")
        offset += length
        print(f"  callee {a:#x} {profile} raw {comparison['raw_equal_bytes']}/{length}, "
              f"fixed {comparison['equal_non_relocation_bytes']}/{comparison['non_relocation_bytes']}, "
              f"CFI {padding}, uncredited")
    require(len(data) == offset, "trailing object data")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = u.load_target()
    binary, records = HERE / "prep.bin", HERE / "preparation.json"
    if args.builds:
        left, right = [path.resolve() for path in args.builds]
        require(left != right, "two independent builds required")
        data, doc = compile_records(node, left)
        require((data, doc) == compile_records(node, right), "clean build disagreement")
        print("Two clean builds agree on parent and callee records")
        if args.write:
            verify(node, data, doc)
            binary.write_bytes(data)
            records.write_text(json.dumps(doc, indent=2) + "\n")
        require(data == binary.read_bytes() and doc == json.loads(records.read_text()), "saved records differ")
    else:
        require(not args.write, "two builds required to write")
    verify(node, binary.read_bytes(), json.loads(records.read_text()))


if __name__ == "__main__":
    main()
