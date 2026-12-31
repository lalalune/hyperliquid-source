"""RE-008 #3928. Compare L1VoteStakes and Proposal byte visitors."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-staking-epoch-bytes"))
from check import GOT, sha, state, unwind, visitors, writers

VOTE_CALLS = {
    58: ("invalid_length", 0x2f7fe90),
    128: ("L1Map", 0x4224ab0),
    314: ("invalid_length", 0x2f7fe90),
    487: ("dying_next", 0x3905690),
    542: ("drop_in_placeI", 0x302dea0),
    550: ("_Unwind_Resume", 0x63f0a50),
}


PROPOSAL_CALLS = {
    **{x: ("invalid_length", 0x2f7fe90) for x in (58, 616, 742, 1255, 1379, 1507, 1854)},
    140: ("StringVisitor", 0x3809440),
    247: ("StringVisitor", 0x3809440),
    371: ("4Time", 0x3d4f340),
    465: ("L1Map", 0x3602ae0),
    932: ("4User", 0x421a320),
    1023: ("VoteWeight", 0x3c334a0),
    1056: ("ProposalCategory", 0x3b6b7c0),
    1719: ("dying_next", 0x3908d80),
    1920: ("drop_in_placeI", 0x3001d80),
    1998: ("_Unwind_Resume", 0x63f0a50),
}


def load(folder, tag):
    objects = [state.Obj(p) for p in sorted((folder/"objects").glob("*.o"))]
    funcs = {fn[0]: fn for obj in objects for fn in obj.funcs}
    defs = {s.name: (obj, s) for obj in objects for s in obj.st.iter_symbols()
            if s.name and isinstance(s["st_shndx"], int)}
    pair, = [(obj, fn) for obj in objects for fn in obj.funcs
             if "ProposalCategory" not in fn[0] and
             all(k in fn[0] for k in (tag, "visit_seq", "SeqDeserializer", "Copied", "rmp_serde"))]
    return pair, funcs, defs


def data(t, obj, sym, defs, funcs, x, vote):
    literals = (44, 292) if vote else (44, 594, 720, 1233, 1357, 1485, 1832)
    if x in literals:
        i = sym["st_shndx"]
        kind, ref, add = obj.relocs[i][0]
        assert kind == 1
        j, pos, _ = obj.referent(ref, add)
        text = b"struct L1VoteStakes with 2 elements" if vote else b"struct Proposal with 7 elements"
        dst = 0x64645b0 if vote else 0x64643c0
        assert obj.bytes(i) == t.read(dst, 16) == struct.pack("<QQ", 0, len(text))
        assert obj.bytes(j)[pos:pos+len(text)] == t.read(t.rel[dst], len(text)) == text
        return dst, dict(literal=text.decode(), at=hex(t.rel[dst]))
    # Same Expected vtable and checked-add Location as the EpochState reader.
    from check import check_data
    if x-7 in literals:
        field, dst = 48, 0x64624d0
    else:
        assert x in ((510, 523) if vote else (1819, 1866, 1881, 1896))
        field, dst = 517, 0x6473f88
    return dst, check_data(t, obj, sym, defs, funcs, field, dst)


def compare(t, folder, tag, offset):
    vote = tag == "L1VoteStakes"
    calls = VOTE_CALLS if vote else PROPOSAL_CALLS
    start, end = (0x2fc6fe0, 0x2fc7210) if vote else (0x2fba770, 0x2fbaf42)
    (obj, (symbol, code, fields, section, pos)), funcs, defs = load(folder, tag)
    assert t.fde[start] == end and pos == 0 and len(code) == end-start
    parent, site = (0x327bf30, 0x327cbb4) if vote else (0x30c6800, 0x30c77f2)
    assert t.fde[parent] == (0x327da47 if vote else 0x30c99de)
    op = writers.tracker.instructions(t, parent)[site]
    assert op.bytes[0] == 232 and visitors.rel(t, site+1) == start
    native = t.read(start, len(code))
    ops = writers.tracker.instructions(t, start)
    if vote:
        assert end in t.fde
        assert (ops[0x2fc7017].op_str, ops[0x2fc7114].op_str) == ("esi, esi", "esi, 1")
        assert ops[0x2fc70cf].op_str == "0x2fc7101"
        assert ops[0x2fc70db].mnemonic == "movzx" and "byte ptr" in ops[0x2fc70db].op_str
        assert ops[0x2fc70e3].mnemonic == "cvtsi2sd" and ops[0x2fc70e3].op_str == "xmm0, eax"
        assert ops[0x2fc70f7].mnemonic == "movsd" and "rbx + 0x20" in ops[0x2fc70f7].op_str
        assert ops[0x2fc718c].mnemonic == "shl" and ops[0x2fc718c].op_str == "r14, 5"
    else:
        assert t.read(end, 1) == bytes([204])
        assert ops[0x2fba7a7].op_str == "esi, esi"
        sites = (0x2fba9d2, 0x2fbaa50, 0x2fbac51, 0x2fbaccd, 0x2fbad4d, 0x2fbaea8)
        for index, va in enumerate(sites, 1):
            assert ops[va].op_str == f"esi, {index}"
        assert ops[0x2fbadeb].op_str == "rax, 3" and ops[0x2fbadef].op_str == "rsi, [rax + rax*4]"
    operands = [i.address+i.size-4-start for i in ops.values()
                if i.mnemonic == "call" or "rip" in i.op_str]
    assert operands == [x for x, *_ in fields] and len(fields) == (16 if vote else 45)
    rows = writers.masks(fields, code)
    hits = [a for a in t.bylen[len(code)] if visitors.matches(code, t.read(a, len(code)), rows)]
    assert hits == [start]
    placed = bytearray(code)
    helpers = {}
    for row, (x, k, sym, add) in zip(rows, fields):
        name = sym.name or obj.sections[sym["st_shndx"]].name.removeprefix(".text.")
        if k == 2:
            dst, meta = data(t, obj, sym, defs, funcs, x, vote)
            row.update(meta)
        else:
            if k == 4:
                part, dst = calls[x]
                assert part in name
                target = dst
            else:
                (dst, target), = [v for key, v in GOT.items() if key in name]
                assert t.rel[dst] == target
                row.update(pointee=hex(target))
            if name in funcs:
                _, b, rr, _, _ = funcs[name]
                actual = t.read(target, t.fde[target]-target)
                match = visitors.matches(b, actual, writers.masks(rr, b))
                assert match == (target not in (0x3905690, 0x3908d80))
                helpers[hex(target)] = dict(compiled=len(b), target=len(actual), masked_equal=match,
                                             compiled_sha256=sha(b), target_sha256=sha(actual))
                if not match and vote:
                    assert len(b) == len(actual) == 938
                    masked = {i for p, *_ in rr for i in range(p, p+4)}
                    diff = [i for i in range(len(b)) if i not in masked and b[i] != actual[i]]
                    assert diff
                    helpers[hex(target)].update(first_difference=diff[0], differences=len(diff))
            else:
                assert name in ("sdallocx", "_Unwind_Resume")
        assert visitors.rel(t, start+x) == dst
        struct.pack_into("<i", placed, x, dst + add - start - x)
        row.update(destination=hex(dst), symbol=name)
    assert placed == native and len(helpers) == (6 if vote else 11)
    swapped = placed.copy()
    left, right = (128, 487) if vote else (371, 932)
    for x, y in ((left, right), (right, left)):
        struct.pack_into("<i", swapped, x, calls[y][1] - 4 - start - x)
    assert swapped != native
    assert not visitors.matches(code[:-1], native, rows)
    for shift in (-1, 1):
        assert not visitors.matches(code, t.read(start+shift, len(code)), rows)
    for r in rows:
        assert not visitors.matches(code, native, [m for m in rows if m != r])
    mask = {q for x, *_ in fields for q in range(x, x+4)}
    assert len(mask) == 4 * len(fields)
    for i in range(len(code)):
        corrupt = placed.copy()
        corrupt[i] ^= 1
        assert corrupt != native and visitors.matches(code, corrupt, rows) == (i in mask)
    return code, dict(start=start, end=end, caller=hex(parent), call=hex(site), raw=native.hex(),
                      symbol=symbol, source_offset=offset, tag=tag, source_body_sha256=sha(code),
                      raw_equal=sum(x == y for x, y in zip(code, native)), target_body_sha256=sha(native),
                      placed_sha256=sha(placed), relocations=rows, helpers=helpers,
                      candidates=len(t.bylen[len(code)]), unwind=unwind(t, start, obj, section))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=6, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    bodies = b""
    records = []
    for i, (tag, prior) in enumerate([("L1VoteStakes", 0x1840660), ("Proposal", 0x18344d0)]):
        first, second, control = args.builds[3*i:3*i+3]
        code, row = compare(t, first, tag, len(bodies))
        assert (code, row) == compare(t, second, tag, len(bodies))
        _, short, fields, _, _ = load(control, tag)[0][1]
        assert len(short) == t.fde[prior] - prior < len(code)
        assert visitors.matches(short, t.read(prior, len(short)), writers.masks(fields, short))
        assert not visitors.matches(short, bytes.fromhex(row["raw"]), writers.masks(fields, short))
        row.update(without_rows=short.hex(), prior=hex(prior))
        records.append(row)
        bodies += code
        masks = 4 * len(row["relocations"])
        print(tag, hex(row["start"]), row["raw_equal"], "raw,", len(code)-masks,
              "unmasked equal,", len(code), "placed. Control", len(short), hex(prior))
    report = dict(target_sha256=state.SHA, records=records)
    for file, content in [("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", bodies)]:
        if args.write:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content
        print(file, sha(content))
    print("Linux x86-64 node #115", state.SHA)
    print("Both build pairs agree. Swapped calls, shifts, truncation, field and bit controls passed.")
