"""RE-008 #3928. Compare CStaking drop glue using only static ELF inputs."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-staking-epoch-bytes"))
from check import GOT, sha, state, unwind, visitors, writers

CASES = (
    (0x18a2700, 0x19123b0, 0x191263c, 0x1914762, 0x18880f0, 0x187d990),
    (0x1db02e0, 0x1e91e20, 0x1e9228e, 0x1e93668, 0x1d9fbd0, 0x1d96a70),
)
SIZE = 1236


def load(folder):
    path = folder / "x86_64-unknown-linux-gnu/release/deps"
    paths = sorted(path.glob("alt_state_decode_bin-*.alt_state_decode.*.rcgu.o.rcgu.o"))
    objects = [state.Obj(p) for p in paths]
    assert len(objects) == 16
    funcs = {fn[0]: fn for obj in objects for fn in obj.funcs}
    pair, = [(obj, fn) for p, obj in zip(paths, objects) if "-cgu.00." in p.name
             for fn in obj.funcs if "drop_in_placeNt" in fn[0] and fn[0].endswith("8CStakingEBI_")]
    funcs.update({fn[0]: fn for fn in pair[0].funcs})
    return pair, funcs


def compare(t, built, case):
    (obj, (symbol, code, fields, section, pos)), funcs = built
    start, parent, site, end, profile, proposal = case
    assert pos == 0 and t.fde[start] == start+len(code) == start+SIZE
    assert t.read(start+SIZE, 1) == b"\xcc" and t.fde[parent] == end
    op = writers.tracker.instructions(t, parent)[site]
    assert op.bytes[0] == 232 and visitors.rel(t, site+1) == start
    native = t.read(start, SIZE)
    ops = writers.tracker.instructions(t, start)
    offsets = [i.address+i.size-4-start for i in ops.values()
               if i.mnemonic == "call" or "rip" in i.op_str
               or (i.bytes[0] == 0xe9 and not start <= int(i.op_str, 16) < start+SIZE)]
    assert offsets == [x for x, *_ in fields]
    assert Counter(k for _, k, *_ in fields) == {4: 36, 9: 11}
    rows = writers.masks(fields, code)
    hits = sorted(a for a in t.bylen[SIZE] if visitors.matches(code, t.read(a, SIZE), rows))
    assert hits == [0x18a2700, 0x1db02e0, 0x4876b70, 0x5637af0]
    placed = bytearray(code)
    helpers, destinations = {}, {}
    for row, (x, k, sym, add) in zip(rows, fields, strict=True):
        name = sym.name or obj.sections[sym["st_shndx"]].name.removeprefix(".text.")
        dst = visitors.rel(t, start+x)
        assert add == -4 and destinations.setdefault(name, dst) == dst
        if name == "_Unwind_Resume":
            assert k == 4 and dst == 0x63f0a50
        else:
            target = dst
            if k == 9:
                (slot, target), = [v for key, v in GOT.items() if key in name]
                assert slot == dst and t.rel[dst] == target
                row.update(pointee=hex(target))
            assert target in t.fde
            if name in funcs:
                _, b, rr, _, _ = funcs[name]
                actual = t.read(target, t.fde[target]-target)
                match = visitors.matches(b, actual, writers.masks(rr, b))
                helpers[hex(target)] = dict(compiled=len(b), target=len(actual), masked_equal=match,
                                             compiled_sha256=sha(b), target_sha256=sha(actual))
            else:
                assert name == "_rjem_sdallocx" or "panic_in_cleanup" in name, name
        struct.pack_into("<i", placed, x, dst + add - start - x)
        row.update(destination=hex(dst), symbol=name)
    assert placed == native
    by_offset = {r["offset"]: r for r in rows}
    for offset, key, dst in [(0xc3, "CValidatorProfile", 0x24ff2f0),
                             (0x11a, "6Hash32", 0x24fe800),
                             (0x441, "CValidatorProfile", profile),
                             (0x459, "6Hash32", proposal)]:
        edge = by_offset[offset]
        assert key in edge["symbol"] and edge["destination"] == hex(dst)
        assert ("VecDeque" if offset < 0x400 else "L1Map") in edge["symbol"]
        if key == "6Hash32":
            assert "8Proposal" in edge["symbol"]
    for dst in (0x24ff2f0, 0x24fe800, 0x24720d0, 0x2475db0):
        assert helpers[hex(dst)]["masked_equal"]
    assert t.read(0x24fe876, 4) == bytes.fromhex("4883c358")
    assert t.read(0x24fe898, 7) == bytes.fromhex("4881c3a0000000")
    assert t.read(0x24fe8a4, 4) == bytes.fromhex("488b73c8")
    wrong = placed.copy()
    struct.pack_into("<i", wrong, 0x11a, 0x24ff2f0-4-start-0x11a)
    assert wrong != native and visitors.matches(code, wrong, rows)
    assert not visitors.matches(code[:-1], native, rows)
    for shift in (-1, 1):
        assert not visitors.matches(code, t.read(start+shift, SIZE), rows)
    for i in range(len(rows)):
        assert not visitors.matches(code, native, rows[:i]+rows[i+1:])
    mask = {q for x, *_ in fields for q in range(x, x+4)}
    assert len(mask) == 188
    for i in range(SIZE):
        corrupt = placed.copy()
        corrupt[i] ^= 1
        assert corrupt != native and visitors.matches(code, corrupt, rows) == (i in mask)
    return dict(start=start, end=start+SIZE, caller=hex(parent), call=hex(site), raw=native.hex(),
                symbol=symbol, source_offset=0, source_body_sha256=sha(code),
                raw_equal=sum(x == y for x, y in zip(code, native)), target_body_sha256=sha(native),
                placed_sha256=sha(placed), relocations=rows, helpers=helpers, hits=list(map(hex, hits)),
                candidates=len(t.bylen[SIZE]), unwind=unwind(t, start, obj, section))


def replay(t, folder):
    built = load(folder)
    return built[0][1][1], [compare(t, built, c) for c in CASES]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=4, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    code, records = replay(t, args.builds[0])
    assert (code, records) == replay(t, args.builds[1])
    default = load(args.builds[2])[0][1][1]
    user = load(args.builds[3])[0][1][1]
    assert len(default) == 1214 and len(user) == 1235
    report = dict(target_sha256=state.SHA, records=records, default_control=default.hex(), user_control=user.hex())
    for file, content in [("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", code)]:
        if args.write:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content
        print(file, sha(content))
    print("Linux x86-64 node #115", state.SHA)
    for r in records:
        h = r["helpers"]
        print(hex(r["start"]), r["raw_equal"], "raw, 1048 unmasked equal, 1236 placed",
              sum(v["masked_equal"] for v in h.values()), "of", len(h), "helpers match outside fields")
    print("Two builds agree. Default import limit", len(default), "User key", len(user))
    print("Wrong edge, shift, truncation, field and bit checks passed.")


if __name__ == "__main__":
    main()
