"""Static comparison of the exchange tracker consumer and cleanup. MIT."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-i3919-tracker-loop-"
KEYS = 0x22bbe80
A, B = 0x2760230, 0x2760380
W, X = 0x27605d0, 0x27604d0
VOTE, ITER, MAP = 0x277d220, 0x277e270, 0x2777290
BIG, SMALL = 0x24444f0, 0x2448aa0


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet+"/bodies.bin", packet+"/census.json"
    fields = [(A, 327, "Exchange tracker loop calling the height watermark"),
              (KEYS, 1179, "BTreeSet from 32-byte tracker keys, 104-byte rows")]
    if [(r["start"], r["end"]-r["start"]) for r in records] != [(a, n) for a, n, _ in fields]:
        raise ValueError("tracker consumer and selector key collector only")
    windows = []
    for i, (a, n, label) in enumerate(fields):
        r = records[i]
        windows.append(dict(id=WINDOW_PREFIX+format(a, "x"), component="abci", target="node115",
                            dependency=None if a == A else "rust-alloc",
                            label=f"{label} ({a:#x})", start=a, end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=path, encoding="binary", offset=r["source_offset"],
                                        length=n, body_sha256=r["source_body_sha256"]),
                            source_kind="Rust 1.95.0, MIT tracker loop and BTreeSet FromIterator probe",
                            boundary_basis="Full FDE, STT_FUNC, tracker call sites and placed CIE/FDE/LSDA",
                            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})


def keys(out):
    found, peers = {}, {}
    for path in sorted((out/"keys/release/deps").glob("exch.exch.*.rcgu.o")):
        with path.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                    continue
                if "BTreeSet" in s.name and "FromIterator" in s.name:
                    require(s["st_size"] not in found, "duplicate collector")
                    found[s["st_size"]] = c.read_symbol(elf, tab, s)
                peers[s.name] = s["st_size"]
    require(set(found) == {1179, 1180}, "collector extents")
    _, code, ops, *_ = found[1180]
    compiled = [(o, sym, peers.get(sym)) for o, _, _, sym in found[1179][2]]
    require(compiled[0][1] == compiled[3][1] and compiled[0][2] == 521, "same iterator")
    return found[1179], dict(peers=compiled, other_symbol=found[1180][0],
                             other_code=code.hex(), other_operands=ops)


def read_build(out):
    pool = {}
    for path in sorted((out/"tracker").glob("tracker.tracker.*.rcgu.o")):
        with path.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                    continue
                if any(n in s.name for n in ("tracker7process", "tracker_watermark", "tracker..Vote",
                                              "10dying_next", "tracker..Map", "tracker8selected")):
                    require(s.name not in pool, "duplicate symbol")
                    pool[s.name] = c.read_symbol(elf, tab, s)
    process, = [v for n, v in pool.items() if "tracker7process" in n]
    result = {A: process, B: process}

    def follow(src, offset):
        n, = [name for o, k, d, name in result[src][2] if (o, k, d) == (offset, 4, -4)]
        return pool[n]

    for src, o, dst in [(A, 213, W), (B, 213, X), (A, 223, VOTE), (A, 253, ITER),
                        (VOTE, 151, BIG), (VOTE, 311, SMALL), (VOTE, 344, MAP)]:
        result[dst] = follow(src, o)
    for src, o, dst in [(A, 299, VOTE), (A, 309, ITER), (ITER, 62, VOTE),
                        (ITER, 141, VOTE), (MAP, 151, SMALL)]:
        require(follow(src, o) == result[dst], "same cleanup definition")
    boundary = follow(A, 35)
    require(boundary[2] == [(2, 9, -4, "next_batch")], "external batch provider")
    result[KEYS], other = keys(out)
    return result, dict(key_controls=other, symbol=boundary[0], body=boundary[1].hex(), operands=boundary[2])


def bindings(a):
    free, resume = c.FREE, c.RESUME
    panic = (9, "panic_in_cleanup", 0x64df4c0)
    vote = (4, "tracker..Vote", VOTE)
    remaining = (4, "IntoIter", ITER)
    if a == KEYS:
        step = (4, "7advance", 0x2390200)
        return [(162, *step), (320, *c.ERROR), (337, *c.ALLOC), (628, *step),
                (790, 4, "do_reserve_and_handle", 0x231e050), (843, *c.ALLOC),
                (949, 4, "bulk_push", 0x1cec4a0), (1054, 4, "insertion_sort_shift_left", 0x26d28e0),
                (1075, 9, "handle_alloc_error", 0x64df490), (1091, *c.ERROR),
                (1108, 9, "driftsort_main", 0x64e4e18), (1167, *free), (1175, *resume)]
    if a in (A, B):
        return [(35, 4, "8selected", 0x28ab0a0 if a == A else 0x28aa370),
                (213, 4, "tracker_watermark", W if a == A else X), (223, *vote),
                (253, *remaining), (299, *vote), (309, *remaining), (317, *resume), (323, *panic)]
    if a in (W, X):
        return [(46, 2, "TRACKER_LOG_DIR", 0x64f01c0), (70, 2, "LOC1", 0x643b2c0),
                (83, 4, "tracker_helper_1", 0x2daf740), (120, 2, "LOC2", 0x643b2d8),
                (146, 4, "tracker_helper_2", 0x28ac490 if a == W else 0x28aced0), (173, *free),
                (192, 2, "TRACKER_LOG_DIR", 0x64f01c0), (214, 2, "TRACKER_LOG_DIR", 0x64f01c0),
                (221, 2, "anon.", 0x63fe250), (228, 2, "anon.", 0x63fe278), (244, 9, "Once4call", 0x64df9f0)]
    if a == VOTE:
        return [(99, *free), (151, 4, "dying_next", BIG), (274, *free), (311, 4, "dying_next", SMALL),
                (344, 4, "tracker..Map", MAP), (352, *resume), (358, *panic)]
    if a == ITER:
        return [(62, *vote), (100, *free), (141, *vote), (170, *free), (178, *resume), (184, *panic)]
    if a == MAP:
        return [(98, *free), (151, 4, "dying_next", SMALL)]
    unwrap = (9, "unwrap_failed", 0x64df830)
    return [(o, *free) for o in ([233, 302] if a == BIG else [229, 298])+[499, 904]]+[
        (911, 2, "anon.", 0x642fba8), (917, *unwrap), (926, 2, "anon.", 0x642fc20), (932, *unwrap)]


def raw(im, a, size):
    start = im.offset(a)
    return im.blob[start:start+size]


def check(im, row, fn):
    a = row["start"]
    name, body, ops, cie, fde, lsda = fn
    target = raw(im, a, row["end"]-a)
    refs = bindings(a)
    require(len(ops) == len(refs) and len(body) == len(target), "extent")
    masks = [dict(offset=o, width=4, kind=k, addend=d) for o, k, d, _ in ops]

    def valid(blob, operands):
        placed = bytearray(body)
        for (o, k, d, s), (i, kind, role, dest) in zip(operands, refs, strict=True):
            addend = 20 if a in (W, X) and i in (46, 214) else -4
            if (o, k, d) != (i, kind, addend) or role not in s or body[o:o+4] != bytes(4):
                return False
            struct.pack_into("<i", placed, o, dest+d-a-o)
        return placed == blob

    require(valid(target, ops), "placement "+hex(a))
    require(not valid(target[:-1], ops) and not valid(target+b"x", ops), "extent mutation")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not valid(bad, ops), "corruption")
    for i, (o, k, d, s) in enumerate(ops):
        for bad in [(o, k, d, "wrong"), (o, k, d+1, s)]:
            require(not valid(target, ops[:i]+[bad]+ops[i+1:]), "operand mutation")
    stats = c.compare(body, target, masks)
    common, placed = bytearray(cie), bytearray(fde)
    require(fde[8:12] == bytes(4) and struct.unpack_from("<IB", fde, 12) ==
            (len(body), 4 if lsda else 0), "frame extent")
    struct.pack_into("<Ii", placed, 4, row["fde"]+4-row["cie"], a-row["fde"]-8)
    if lsda:
        require(lsda == raw(im, row["lsda"], len(lsda)), "exception table")
        struct.pack_into("<i", placed, 17, row["lsda"]-row["fde"]-17)
        struct.pack_into("<i", common, 19, 0x64efa28-row["cie"]-19)
    else:
        require(row["lsda"] is None, "unexpected LSDA")
    actual = c.frame(im.blob, im.offset(row["fde"]))
    require(common == c.frame(im.blob, im.offset(row["cie"])), "CIE")
    if a == BIG:
        require(len(placed) == 84 and placed[4:] == actual[4:]+bytes(4), "cursor padding")
    else:
        require(actual == placed, "FDE "+hex(a))
    print(hex(a), "raw", stats["raw_equal_bytes"], "outside", stats["equal_non_relocation_bytes"],
          "placed", len(body), "CIE FDE target-FDE LSDA", len(cie), len(fde), len(actual), len(lsda))
    return dict(start=a, end=row["end"], symbol=name, source_body_sha256=c.digest(body),
                target_body_sha256=c.digest(target), target_hex=target.hex(), comparison=stats,
                operands=ops, relocations=masks, fields=refs, row=row, cie=cie.hex(), fde=fde.hex(),
                placed_cie=common.hex(), placed_fde=placed.hex(), actual_fde=actual.hex(), lsda=lsda.hex(),
                rejected=dict(bytes=len(body), extents=2, symbols=len(ops), addends=len(ops)))


if __name__ == "__main__":
    path = Path.cwd()/"research/work-items/RE-010-i3919-exchange-scan-map/census.py"
    spec = importlib.util.spec_from_file_location("scan", path)
    c = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(c)
    require = c.require
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    one, two = map(Path, sys.argv[1:3])
    functions, boundary = read_build(one)
    require(one.resolve() != two.resolve() and (functions, boundary) == read_build(two), "rebuild")
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    results = {a: check(im, rows[a], fn) for a, fn in functions.items()}
    body = functions[A][1]
    mask = {i for o, *_ in functions[A][2] for i in range(o, o+4)}
    twins = []
    for a, row in rows.items():
        if row["end"]-a != len(body):
            continue
        data = raw(im, a, len(body))
        if all(i in mask or x == data[i] for i, x in enumerate(body)):
            dest = [a+o+4+struct.unpack_from("<i", data, o)[0] for o, *_ in functions[A][2]]
            twins.append(dict(row=row, destinations=dest))
    print("copies", [hex(v["row"]["start"]) for v in twins])
    require({A, B} == {v["row"]["start"] for v in twins}, "both instances")
    collectors = []
    for a, row in rows.items():
        if row["end"]-a != len(functions[KEYS][1]):
            continue
        data = raw(im, a, 1179)
        masked = {i for o, *_ in functions[KEYS][2] for i in range(o, o+4)}
        if all(i in masked or x == data[i] for i, x in enumerate(functions[KEYS][1])):
            dests = [a+o+4+struct.unpack_from("<i", data, o)[0] for o, *_ in functions[KEYS][2]]
            collectors.append(dict(row=row, destinations=dests))
    print("key copies", [hex(v["row"]["start"]) for v in collectors])
    require([v["row"]["start"] for v in collectors] == [KEYS], "collector uniqueness")
    require(rows[0x28ab0a0]["end"] == 0x28abdc3 and rows[0x22bb880]["end"] == 0x22bbd19,
            "selector and negative extent")
    edges = []
    for site, dest in [(0x28ab4f5, KEYS), (0x28ab508, 0x36c7f70), (0x28ab611, 0x22bb880)]:
        code = raw(im, site, 5)
        require(code[0] == 0xe8 and site+5+struct.unpack_from("<i", code, 1)[0] == dest, "selector edge")
        edges.append(dict(site=site, context=raw(im, site-12, 32).hex(), target=rows[dest]))
    key_helpers = {}
    for off, symbol, size in boundary["key_controls"]["peers"]:
        if size is None:
            continue
        dest, = [dest for i, _, _, dest in bindings(KEYS) if i == off]
        key_helpers[off] = dict(symbol=symbol, compiled=size, target=rows[dest])
        print("key helper", off, hex(dest), size, rows[dest]["end"]-dest)
    c.RELATIVE[0x64e4e18] = 0x36e3320
    parent = rows[0x2beecd0]
    require(parent["end"] == 0x2bef496, "exchange consumer")
    for site, dest in [(0x2beeea8, A), (0x2beeec8, B)]:
        call = raw(im, site, 5)
        require(call[0] == 0xe8 and site+5+struct.unpack_from("<i", call, 1)[0] == dest, "consumer edge")
    c.RELATIVE.update({0x64df830: 0x1680c10, 0x64df9f0: 0x5c87d50})
    locations = {}
    for site, line, column, suffix in [(0x643b2c0, 174, 42, b"abci/hash_signature_tracker.rs"),
                                       (0x643b2d8, 184, 22, b"abci/hash_signature_tracker.rs"),
                                       (0x642fba8, 600, 48, b"btree/navigate.rs"),
                                       (0x642fc20, 198, 39, b"btree/navigate.rs")]:
        address = 0x44d8e1 if line in (174, 184) else 0x43a956
        c.RELATIVE[site] = address
        meta = raw(im, site, 24)
        length, l, col = struct.unpack("<8xQII", meta)
        path = raw(im, address, length)
        require(path.endswith(suffix) and (l, col) == (line, column), "location")
        locations[site] = dict(record=meta.hex(), path=path.decode())
    expect = {A: [0x2beeea8], B: [0x2beeec8], W: [0x2760304, 0x2760b2b], X: [0x2760454, 0x276101b],
              0x28ab0a0: [0x2760252], 0x28aa370: [0x27603a2]}
    observed = {a: [] for a in expect}
    base, text = im.text_bytes()
    for op in (bytes([232]), bytes([233])):
        i = text.find(op)
        while 0 <= i < len(text)-4:
            a = base+i+5+struct.unpack_from("<i", text, i+1)[0]
            if a in expect:
                require(op == bytes([232]), "unexpected jump")
                observed[a].append(base+i)
            i = text.find(op, i+1)
    require(observed == expect, "direct candidate set")
    main = results.pop(A)
    main["source_offset"] = 0
    key = results.pop(KEYS)
    key["source_offset"] = len(body)
    body += functions[KEYS][1]
    for a, rec in results.items():
        rec["source_hex"] = functions[a][1].hex()
    doc = dict(target_sha256=c.TARGET, records=[main, key], controls=results,
               key_copies=collectors, selector_edges=edges, key_helpers=key_helpers, selector=boundary,
               copies=twins, locations=locations, callers_e8=observed, slots=c.slots(im), parent=parent, callers=raw(im, 0x2beee92, 59).hex(),
               external=[rows[a] for a in (0x28ab0a0, 0x28aa370, 0x2daf740, 0x28ac490, 0x28aced0)])
    for p, data in [(HERE/"bodies.bin", body), (HERE/"census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[3:] == ["--save"]:
            p.write_bytes(data)
        require(p.read_bytes() == data, "archive "+p.name)
