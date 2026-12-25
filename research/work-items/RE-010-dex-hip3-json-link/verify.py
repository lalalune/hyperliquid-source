"""RE-010 #3920. Follow linked MainOrHip3 reader paths on node #115."""
from collections import defaultdict
import io
import json
from pathlib import Path
import runpy
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ITEMS = Path("research/work-items")
J = runpy.run_path(str(ITEMS/"RE-010-dex-hip3-joint/verify.py"))
from tree import ELFFile, bp, digest, eh_frame_records, read, relas, require, unwind

fields, flip = J["HIGH"]["fields"], J["HIGH"]["flipped"]
resolve = J["resolve"]
ROOT, PEEK, POS, PARSE, RAW, ESC = 0x1e14ba0, 0x1d75420, 0x5c56920, 0x5c56b60, 0x5c56f10, 0x5c55f50
SITES = {
    PEEK: {39: POS, 58: 0x64e0b08, 65: 0x64c24e0, 71: 0x64df520, 84: 0x1daeb80,
           92: 0x63f0a50, 98: 0x64df4c0},
    POS: {29: 0x64eb010, 67: 0x64c2480, 81: 0x64df570, 95: 0x64eb018, 140: 0x64c2498,
          154: 0x64df570, 161: 0x64c2450, 167: 0x64df520, 174: 0x64c2468, 180: 0x64df848},
    PARSE: {27: 0x64df508, 75: ESC, 96: 0x5c567c0, 222: 0x5c57df0, 312: 0x64df508,
            465: 0x5c56600, 490: 0x64c2438, 502: 0x64df570, 509: 0x64c2420, 521: 0x64df570,
            528: 0x64c2408, 540: 0x64df570, 571: 0x5c57df0, 600: 0x64c23f0, 615: 0x64df620},
    RAW: {28: 0x64df508, 71: ESC, 155: 0x64eb008, 214: 0x64df508, 346: 0x5c57df0,
          356: 0x64df508, 431: 0x64df508, 573: 0x5c56600, 622: 0x5c57df0, 650: 0x64c23f0,
          662: 0x64df620, 669: 0x64c2390, 681: 0x64df620, 688: 0x64c23a8, 694: 0x64df520},
    ESC: {57: 0x946230, **dict.fromkeys([84, 116, 148, 180, 209, 238, 267, 296], 0x64df688),
          358: 0x5c56660, 416: 0x5c566b0, 438: 0x5c56110},
}
for start, syntax, drop in ((0x5c56600, 34, 64), (0x5c56660, 34, 61),
                            (0x5c566b0, 41, 52), (0x5c56760, 34, 63)):
    SITES[start] = {22: POS, syntax: 0x64e0b08, drop: 0x5c56a30, drop+8: 0x63f0a50, drop+14: 0x64df4c0}
SITES[0x5c56110] = {33: 0x5c571d0, 137: 0x64df688, 282: 0x5c571d0, 446: 0x5c56660,
                    504: 0x5c56660, 801: ESC, 913: 0x456210, 925: 0x450670, 964: 0x5c566b0,
                    **dict.fromkeys([562, 1055, 1162, 1195, 1228], 0x5c57df0),
                    1244: 0x64c2528, 1250: 0x64df520}
SITES[0x5c571d0] = {76: 0x64ec4f8, 83: 0x64ec500, 151: 0x5c56760, 172: 0x5c56760,
                    184: 0x64c2510, 196: 0x64df570, 203: 0x64c24f8, 209: 0x64df520}
for start in (0x1daeb80, 0x5c56a30):
    SITES[start] = {**dict.fromkeys([113, 155, 214, 230], 0x64df4a0), 238: 0x63f0a50}
CELLS = {0x64eb010: (0x64fdc08, 0x47562d0, "memrchr_raw"),
         0x64eb018: (0x64fdc00, 0x4756570, "count_raw"),
         0x64eb008: (0x64fdbf8, 0x4756010, "memchr2_raw")}
GOT = {0x64df4a0: (0x635de30, "_rjem_sdallocx"),
       0x64df570: (0x16817e0, "slice_index_fail"), 0x64df520: (0x1681da0, "add_overflow"),
       0x64df848: (0x1681e40, "sub_overflow"), 0x64df688: (0x141e080, "grow_one"),
       0x64df620: (0x1680cbf, "panic_bounds_check"), 0x64df4c0: (0x1680cab, "panic_in_cleanup"),
       0x64e0b08: (0x5c54800, "6syntax")}
LEAVES = {0x141e080, 0x5c54800, 0x5c567c0, 0x5c57df0,
          0x4756010, 0x47562d0, 0x4756570}


def switch(o, s, g, node, link, a, d, pc, t):
    require(g.data() == bytes(336) and t[42:54].hex() == "83c0de83f8530f875b010000", "range")
    starts = {i.address for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(t, ESC)}
    cases = []
    for i, k, add, name, _ in relas(o, g):
        require((i, k, name) == (4*len(cases), 2, s.name) and ESC+add-i in starts, "table entry")
        cases.append(add-i)
    require(len(cases) == 84, "table extent")
    for elf, start, base in ((node, ESC, a), (link, pc, d)):
        data = read(elf, base, 336, ".rodata")
        expected = struct.pack("<84i", *(start+x-base for x in cases))
        require(data == expected and data[4:8]+data[:4]+data[8:] != expected, "switch placement")
    arms = {chr(i): hex(ESC+cases[i-34]) for i in range(256)
            if 34 <= i <= 117 and ESC+cases[i-34] != 0x5c560e1}
    require(set(arms) == set('"\\/bfnrtu') and len(set(arms.values())) == 9, "escape alphabet")
    print("arms", arms)
    return cases


def image(build):
    out = build/"release"
    elf = ELFFile(io.BytesIO((out/"alt_state_decode_bin").read_bytes()))
    funcs = list(J["functions"](elf))
    defs = defaultdict(list)
    for path in sorted((out/"deps").glob("alt_state_decode_bin-*.rcgu.o.rcgu.o")):
        o = ELFFile(io.BytesIO(path.read_bytes()))
        for z in J["functions"](o):
            defs[z.name].append((o, o.get_section(z["st_shndx"]), z))
    return elf, funcs, defs


def control(build):
    link, funcs, _ = image(build)
    peek, = [s for s in funcs if "10peek_error" in s.name and "16alt_state_decode" in s.name]
    esc, = [s for s in funcs if "18parse_slice_escape" in s.name]
    p, e = peek["st_value"], esc["st_value"]
    b = read(link, p, peek["st_size"], ".text")
    j = read(link, e, esc["st_size"], ".text")
    require(len(b) == 103 and b[38:40] == b"\xff\x15" and len(j) == 5 and j[0] == 233, "negative build")
    require(any(x["st_value"] == J["relative"](link)[resolve(b, p, 40)]
                and "position_of_index" in x.name for x in funcs), "indirect position")
    print("control peek", len(b), b[38:40].hex(), "escape", len(j), j[0])


def collect(build):
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == J["HIGH"]["SHA"], "node #115")
    frames = {f["start"]: f for f in eh_frame_records(raw)[1]}
    node = ELFFile(io.BytesIO(raw))
    link, funcs, defs = image(build)
    rel, local = map(J["relative"], (node, link))
    imports = [(elf, J["imports"](elf)) for elf in (node, link)]
    old = json.loads((ITEMS/"RE-010-dex-hip3-dispatch/flow.json").read_text())["records"][str(ROOT)]
    root, = [y for y in funcs if "MainOrHip3" in y.name and "StrRead" in y.name and y["st_size"] == 8281]
    other, = [y for y in funcs if "9SliceRead" in y.name and "13parse_str_raw" in y.name]
    queue = [(ROOT, root["st_value"]), (RAW, other["st_value"])]
    pcs, records, locations, local_drop = {}, {}, {}, {}
    totals = [0]*4

    def function(pc, name=None):
        y, = [y for y in funcs if y["st_value"] == pc and (name is None or name == y.name)]
        return y

    while queue:
        va, pc = queue.pop(0)
        if va in pcs:
            require(pcs[va] == pc, "conflicting placement")
            continue
        pcs[va] = pc
        y = function(pc)
        if va == 0x5c56a30:
            (o, s, z), = [row for row in defs[y.name] if row[0] is local_drop[va]]
        else:
            (o, s, z), = defs[y.name]
        fr = frames[va]
        n = fr["end"]-va
        b, t = s.data(), read(node, va, n, ".text")
        require(len(b) == z["st_size"] == y["st_size"] and z["st_value"] == 0, "compiler extent")
        f = read(link, pc, len(b), ".text")
        pairs = list(fields(o, s))
        mask = [r for r, _ in pairs]
        require(bp.compare(b, f, mask)["relocation_qualified"], "object/link")
        rec = records[hex(va)] = dict(frame=fr, size=len(b), source=digest(b), target=digest(t),
                                      role=J["DROP"]["canonical"](y.name))
        require(n == len(b), "extent")
        cmp = bp.compare(b, t, mask)
        rec["raw"] = cmp["raw_equal_bytes"]
        if va == ROOT:
            require(digest(b) == old["source_sha256"] and digest(t) == old["target_sha256"] and
                    len(cmp["non_relocation_difference_offsets"]) == 576 and len(mask) == 175, "reader")
            selected = []
            for r, prev in zip(mask, old["field_pairs"], strict=True):
                require(all(r[key] == prev[key] for key in ("kind", "offset", "width", "addend")), "pair")
                a = prev["target_base"]
                if a not in (PEEK, 0x64e08f8):
                    continue
                i, j = r["offset"], prev["target_offset"]
                d = resolve(f, pc, i)
                require(resolve(t, va, j) == a, "reader edge")
                if a == PEEK:
                    require(r["kind"] == 4 and "peek_error" in function(d, r["symbol"].split(".text.unlikely.")[-1]).name, "peek")
                    queue.append((PEEK, d))
                else:
                    require(r["kind"] == 9 and rel[a] == PARSE and
                            "9parse_str" in function(local[d], r["symbol"]).name, "reader GOT")
                    queue.append((PARSE, local[d]))
                selected.append([i, j, hex(a)])
            require(len(selected) == 16 and sum(i != j for i, j, _ in selected) == 4, "root count")
            rec["selected"] = selected
            print(hex(va), "raw", rec["raw"], n, "576 fixed differences", len(selected), "selected")
            continue
        require(cmp["relocation_qualified"] and not bp.compare(b, flip(t, 0), mask)["relocation_qualified"], "fixed")
        rec["unwind"] = unwind(node, fr, y.name, o, s)
        edges = rec["edges"] = []
        print(hex(va), rec["raw"], n, len(mask), "LSDA", bool(fr["lsda"]))
        totals = [x+y for x, y in zip(totals, [rec["raw"], n, n-4*len(mask), len(mask)])]
        if va == PARSE:
            require(t[66:74].hex() == "be010000004c89e2", "validate")
        if va == RAW:
            require(t[65:70].hex() == "31f64c89fa", "raw")
        if va in SITES:
            require(set(SITES[va]) == {r["offset"] for r in mask}, "field set")
        for j, (r, g) in enumerate(pairs):
            i, k, name = r["offset"], r["kind"], r["symbol"]
            a, d = resolve(t, va, i), resolve(f, pc, i)
            require(r["width"] == 4 and r["addend"] == -4 and k in (2, 4, 9) and b[i:i+4] == bytes(4), "field")
            require(not bp.compare(b, t, mask[:j]+mask[j+1:])["relocation_qualified"], "omission")
            require(bp.compare(b, flip(f, i), mask)["relocation_qualified"] and
                    resolve(flip(f, i), pc, i) != d, "changed destination")
            edges.append([i, k, hex(a), t[i:i+4].hex()])
            if va in LEAVES:
                continue
            require(SITES[va][i] == a, "node destination")
            if a in CELLS:
                cell, target, tag = CELLS[a]
                require(k == 9 and tag in name and rel[a] == cell and rel[cell] == target and
                        tag+"6detect" in function(local[local[d]]).name, "dispatch cell")
                queue.append((target, local[local[d]]))
            elif a in GOT:
                v, tag = GOT[a]
                require(k == 9 and rel[a] == v and tag in function(local[d], name).name, "GOT")
                if v in LEAVES:
                    queue.append((v, local[d]))
            elif a in (0x64df508, 0x63f0a50):
                for (elf, imp), addr in zip(imports, (a, d)):
                    if a == 0x64df508:
                        require(k == 9 and imp[addr, 6] == name == "memcpy", "memcpy")
                    else:
                        plt = read(elf, addr, 6, ".plt")
                        require(k == 4 and plt[:2] == b"\xff\x25" and
                                imp[resolve(plt, addr, 2), 7] == name == "_Unwind_Resume", "resume")
            elif a == 0x946230:
                require(k == 2 and va == ESC, "table")
                rec["switch"] = switch(o, s, g, node, link, a, d, pc, t)
            elif a in (0x64ec4f8, 0x64ec500):
                high = a == 0x64ec4f8
                base = 0x9466d0 if high else 0x9464d0
                require(k == 9 and name.endswith("HEX1" if high else "HEX0") and rel[a] == base, "hex GOT")
                table = [int(chr(x), 16) << (4 if high else 0) if chr(x) in "0123456789abcdefABCDEF"
                         else -1 for x in range(256)]
                data = struct.pack("<256h", *table)
                require(read(node, base, 512, ".rodata") == data == read(link, local[d], 512, ".rodata"), "hex table")
                require(read(node, 0x9464d0 if high else 0x9466d0, 512, ".rodata") != data, "swapped HEX")
                edges[-1].append(digest(data))
            elif a in (0x456210, 0x450670):
                vec = read(node, a, 16, ".rodata")
                require(k == 2 and vec == read(link, d, 16, ".rodata"), "UTF-8 vector")
                edges[-1].append(vec.hex())
            elif k == 2:
                require(rel[a] == 0x4365e0, "path")
                rows = []
                for elf, addr, pointers in ((node, a, rel), (link, d, local)):
                    size, line, col = struct.unpack("<QII", read(elf, addr+8, 16, ".data.rel.ro"))
                    path = read(elf, pointers[addr], size, ".rodata")
                    require(path == b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/read.rs", "reader source")
                    rows.append([line, col])
                require(locations.setdefault(hex(a), rows) == rows, "repeated location")
            else:
                require(k == 4 and function(d, name.removeprefix(".text.unlikely.").removeprefix(".text.")), "direct")
                if a == 0x5c56a30:
                    require(g and local_drop.setdefault(a, o) is o, "local ErrorCode definition")
                queue.append((a, d))
    require(pcs.keys() == SITES.keys() | LEAVES | {ROOT}, "closure")
    require(len(set(pcs.values())) == len(pcs), "aliased helpers")
    require(records["0x1daeb80"]["source"] == records["0x5c56a30"]["source"] and
            records["0x1daeb80"]["target"] != records["0x5c56a30"]["target"], "drop twins")
    # The two same-sized dispatchers have identical compiler text. The cells
    # distinguish them even though swapping them leaves all text intact.
    require(records["0x47562d0"]["source"] == records["0x4756570"]["source"], "detectors")
    reverse, count = local[resolve(read(link, pcs[POS], 184, ".text"), pcs[POS], 29)], local[
        resolve(read(link, pcs[POS], 184, ".text"), pcs[POS], 95)]
    swapped = dict(local)
    swapped[reverse], swapped[count] = local[count], local[reverse]
    require(swapped[reverse] != pcs[0x47562d0] and swapped[count] != pcs[0x4756570], "swapped cells")
    # A second valid peek_error has the right shape, but the parent selects
    # only its own instance. Test an actual redirect of one parent call.
    twin, = [x for x in funcs if "10peek_error" in x.name and x["st_value"] != pcs[PEEK]]
    require(twin["st_size"] == 102, "other peek_error")
    changed = bytearray(read(link, pcs[ROOT], 8281, ".text"))
    struct.pack_into("<i", changed, 125, twin["st_value"]-pcs[ROOT]-129)
    require(resolve(changed, pcs[ROOT], 125) != pcs[PEEK] == resolve(changed, pcs[ROOT], 2779),
            "redirected peek")
    print("swapped memchr cells and redirected first peek select wrong copies")
    print("qualified", len(SITES)+len(LEAVES), "raw/extent/fixed/fields", totals, "Locations", len(locations))
    inputs = {path: digest((build/path).read_bytes()) for path in (
        "serde_core/src/de/value.rs", "harness/Cargo.lock", "serde_json/src/read.rs",
        "memchr/src/arch/generic/memchr.rs", "harness/l/src/dex.rs")}
    return dict(sha256=digest(raw), inputs=inputs, records=records, locations=locations, totals=totals)


if __name__ == "__main__":
    base = Path(sys.argv[1])
    control(Path(sys.argv[2]))
    data = collect(base)
    (base/"report.json").write_text(json.dumps(data, sort_keys=True, indent=2)+"\n")
