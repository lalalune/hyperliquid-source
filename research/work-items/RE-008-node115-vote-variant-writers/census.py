"""Follow VoteGlobalAction's ELF calls to complete MessagePack variant writers."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-008-i3926-global-vote-53b2db0"
sys.path.insert(0, str(PRIOR))
from census import Image, NODE, SHA, compare, digest, load, require, summarize
from fde_extents import eh_frame_records

PARENT = 0x53b2db0
# Stable selector is the caller tag. The child symbol comes from that site's RELA.
CASES = {
    "s": 0x52fee50, "mmm": 0x52ff5a0, "nnn": 0x52ffcb0, "Q": 0x52ffcb0,
    "PP": 0x5300390, "iii": 0x53005a0, "g": 0x53008e0, "xx": 0x5300ce0,
    "r": 0x53012e0, "fff": 0x5301970, "JJ": 0x5302880, "u": 0x5302b50,
    "YY": 0x5302e20, "BB": 0x53031c0, "kkk": 0x5303f40, "DD": 0x5304310,
    "ggg": 0x5304ef0, "qqq": 0x5305230,
}
COMMON = {"9write_str": 0x57cf860, "11finish_grow": 0x5963650,
          "21do_reserve_and_handle": 0x5963a10}
PAYLOAD = {
    "s": 0x52dcc80, "mmm": 0x53a6bc0, "nnn": 0x57d00b0, "PP": 0x53c3030,
    "iii": 0x529dbc0, "g": 0x5360380, "xx": 0x52ad1e0, "r": 0x52db1e0,
    "fff": 0x53af3d0, "u": 0x52cd190, "YY": 0x50cbfe0, "BB": 0x53a45d0,
    "kkk": 0x53a6bc0, "DD": 0x53aafb0, "ggg": 0x52a65d0, "qqq": 0x53af740,
}
MAPS = {"s", "iii", "xx", "r", "u", "ggg"}
LITERALS = {"reduceOnly": 0x929076, "disabled": 0x459bf8, "enabled": 0x928f78}


def word(data, at):
    return struct.unpack_from("<I", data, at)[0]


def frames(base, wanted):
    result = {}
    for path in base.glob("out/x86_64-unknown-linux-gnu/release/deps/alt_action_harness-*.rcgu.o"):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF") or b"25serialize_newtype_variant" not in raw:
            continue
        obj = ELFFile(io.BytesIO(raw))
        rel = obj.get_section_by_name(".rela.eh_frame")
        if not rel:
            continue
        tab = obj.get_section(rel["sh_link"])
        data = obj.get_section_by_name(".eh_frame").data()
        aliases = {}
        for sym in tab.iter_symbols():
            if sym.name in wanted and sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                require(sym["st_value"] == 0, "partial section")
                aliases.setdefault(sym["st_shndx"], []).append(sym.name)
        for r in rel.iter_relocations():
            idx = tab.get_symbol(r["r_info_sym"])["st_shndx"]
            if not isinstance(idx, int):
                continue
            sec = obj.get_section(idx)
            for name in aliases.get(idx, []):
                require(r["r_info_type"] == 2 and r["r_addend"] == 0 and name not in result, name)
                pc = r["r_offset"]
                cie = pc - 4 - word(data, pc - 4)
                require(sec.data() == wanted[name] and word(data, pc + 4) == len(sec.data()), name)
                result[name] = (data[cie:cie+4+word(data, cie)], data[pc-8:pc-4+word(data, pc-8)])
    require(result.keys() == wanted.keys(), "missing source frames")
    return result


def parent(im, base):
    shared, functions = load(base)
    (body, fields), = [v[0] for n, v in functions.items()
                       if "VoteGlobalAction" in n and "9serialize17" in n and len(v[0][0]) == 9445]
    target = im.body(PARENT)
    require(compare(body, target, [r for r, _ in fields])["relocation_qualified"], "parent code")
    prior = json.loads((PRIOR / "census.json").read_bytes())["records"][0]
    require(prior["start"] == PARENT and digest(body) == prior["source_body_sha256"], "parent")
    edges = prior["references"]
    names, calls, targets = {}, {}, {}
    for i, ((row, (kind, name)), ref) in enumerate(zip(fields, edges, strict=True)):
        off = row["offset"]
        dest = im.operand(PARENT, off)
        require(off == ref["offset"] and hex(dest) == ref["destination"], ref)
        if row["kind"] == 2:
            if kind == "symbol":
                kind, name = shared[name]
            if kind == "bytes":
                literal = bytes.fromhex(name)
                require(literal.decode() == ref["literal"] and im.at(dest, len(literal)) == literal, ref)
            else:
                require(kind == "table" and name == ref["arm_offsets"] ==
                        [dest+x-PARENT for x in struct.unpack("<114i", im.at(dest, 456))], ref)
            continue
        require(row["kind"] == 4 and kind == "symbol" and target[off-1] == 0xe8, ref)
        require(targets.setdefault(name, dest) == dest and dest in im.ends, dest)
        if dest in CASES.values():
            tag = edges[i-1]["literal"]
            require(edges[i-2]["literal"] == "VoteGlobalAction" and CASES[tag] == dest
                    and "25serialize_newtype_variant" in name and tag not in names, tag)
            names[tag] = name
            calls[tag] = dict(site=hex(PARENT+off-1), call=target[off-1:off+4].hex())
    require(names.keys() == CASES.keys(), "tag set")
    results = {}
    for name, dest in targets.items():
        (code, rels), = functions[name]
        t = im.body(dest)
        results[name] = len(t) == len(code) and compare(code, t, [r for r, _ in rels])["relocation_qualified"]
    print("parent", hex(PARENT), "qualified callees", sum(results.values()), "of", len(results))
    return names, calls, shared, functions


def check_child(im, start, code, rels, tag, shared, functions):
    target = im.body(start)
    fields = [r for r, _ in rels]
    score = compare(code, target, fields)
    require(score["relocation_qualified"], tag)
    placed = bytearray(code)
    bindings = []
    for r, (kind, name) in rels:
        off = r["offset"]
        require(r["addend"] == -4 and code[off:off+4] == bytes(4), r)
        if r["kind"] == 2:
            require(tag == "JJ", tag)
            if kind == "symbol":
                kind, name = shared[name]
            require(kind == "bytes", kind)
            literal = bytes.fromhex(name)
            dest = LITERALS[literal.decode()]
            require(im.at(dest, len(literal)) == literal, name)
            record = dict(literal=literal.decode())
        else:
            require(kind == "symbol" and r["kind"] == 4 and code[off-1] == 0xe8, r)
            role = name.split("17h")[0]
            common = [va for stem, va in COMMON.items() if stem in role]
            if common:
                dest, = common
            else:
                dest = PAYLOAD[tag]
                stem = "11collect_seq" if tag in MAPS else "10write_uint" if tag == "nnn" else "9serialize"
                require(stem in role, role)
            (body, subrels), = functions[name]
            callee = im.body(dest)
            status = "extent mismatch"
            if len(body) == len(callee):
                sub = compare(body, callee, [field for field, _ in subrels])
                status = "qualified" if sub["relocation_qualified"] else "code mismatch"
            record = dict(role=role, object_bytes=len(body), target_bytes=len(callee),
                          body_hash=digest(body), target_hash=digest(callee), result=status)
        require(im.operand(start, off) == dest, (tag, off))
        struct.pack_into("<i", placed, off, dest-start-off-4)
        bindings.append(dict(offset=off, destination=hex(dest), **record))
    require(placed == target, tag)
    for i in range(len(code)):
        placed[i] ^= 1
        require(placed != target, i)
        placed[i] ^= 1
    try:
        compare(code[:-1], target, fields)
    except ValueError:
        pass
    else:
        raise ValueError("truncation")
    return score, bindings


def analyze(im, base, index):
    names, calls, shared, functions = parent(im, base)
    wanted = {n: functions[n][0][0] for n in names.values()}
    unwind = frames(base, wanted)
    windows, pool, offsets = [], bytearray(), {}
    for tag, a in sorted(CASES.items(), key=lambda pair: pair[1]):
        if tag == "Q":
            continue
        name = names[tag]
        (body, rels), = functions[name]
        tags = [t for t in CASES if CASES[t] == a]
        score, bindings = check_child(im, a, body, rels, tag, shared, functions)
        cie, fde = unwind[name]
        entry = index[a]
        def block(at):
            return im.at(at, 4 + word(im.at(at, 4), 0))
        target_fde = block(entry["fde"])
        require(not entry["lsda"] and cie == block(entry["cie"]) and
                fde[12:].rstrip(b"\0") == target_fde[12:].rstrip(b"\0"), tag)
        for other in tags[1:]:
            (alias, alias_rels), = functions[names[other]]
            require((alias, alias_rels) == (body, rels), "shared target")
            ac, af = unwind[names[other]]
            require(ac == cie and af[12:].rstrip(b"\0") == fde[12:].rstrip(b"\0"), other)
        if body not in offsets:
            offsets[body] = len(pool)
            pool.extend(body)
        windows.append(dict(start=a, end=im.ends[a], component="consensus", dependency="vendored-crates",
                            symbol="rmp-serde 1.3.0 serialize_newtype_variant for VoteGlobalAction " + "/".join(tags),
                            calls={t: calls[t] for t in tags}, offset=offsets[body], body_sha256=digest(body),
                            target_body_sha256=digest(im.body(a)), relocations=[r for r, _ in rels],
                            bindings=bindings, comparison=score, cie=cie.hex(), frame=entry,
                            target_fde=target_fde.hex(), object_cfi=fde[12:].rstrip(b"\0").hex()))
    return bytes(pool), windows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", type=Path, nargs=3, help="first repeat control")
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    print("RE-008 #3926 Linux x86-64 #115", SHA)
    im = Image(NODE.read_bytes())
    index = {x["start"]: x for x in eh_frame_records(im.data)[1] if x["start"] in CASES.values()}
    require(len(index) == 17, index)
    first, second, control = args.builds
    require(len({d.resolve() for d in args.builds}) == 3, "independent build directories")
    pool, windows = analyze(im, first, index)
    require((pool, windows) == analyze(im, second, index), "repeat")
    names, _, _, functions = parent(im, control)
    negative = {}
    for tag in sorted(MAPS | {"Q"}):
        (body, fields), = functions[names[tag]]
        require(len(body) == (574 if tag == "Q" else 308) and len(body) != len(im.body(CASES[tag])), tag)
        negative[tag] = dict(length=len(body), sha256=digest(body))
    print("control", {t: v["length"] for t, v in negative.items()})
    for w in windows:
        c = w["comparison"]
        print(hex(w["start"]), "/".join(w["calls"]), c["bytes"], c["raw_equal_bytes"],
              c["non_relocation_bytes"], w["body_sha256"], "->", w["target_body_sha256"])
    totals = summarize([w["comparison"] for w in windows])
    print(totals, "distinct objects", len(set(w["offset"] for w in windows)))
    print("CFI agrees, one bit per placed byte and all truncations rejected")
    # c80cb17e9c registered the seven 308-byte copies during review.
    # Keep their full direct comparisons, outside the registrar's window list.
    existing = [w for w in windows if w["end"] - w["start"] == 308]
    new = [w for w in windows if w not in existing]
    require({next(iter(w["calls"])) for w in existing} ==
            {"mmm", "PP", "g", "fff", "BB", "kkk", "DD"}, "covered tags")
    added = summarize([w["comparison"] for w in new])
    print("registration delta", added)
    doc = dict(target_sha256=SHA, summary=totals, registration=added, control=negative,
               windows=new, already_covered=existing)
    for filename, data in [("bodies.bin", pool), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        print(filename, digest(data))
        if args.record:
            (HERE / filename).write_bytes(data)
        require((HERE / filename).read_bytes() == data, filename)
    if args.register:
        spec = importlib.util.spec_from_file_location("state", HERE.parent / "RE-008-alt-state-decoders/census.py")
        state = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(state)
        state.HERE = HERE
        state.register()


if __name__ == "__main__":
    main()
