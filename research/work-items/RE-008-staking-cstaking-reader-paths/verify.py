"""#3928. Bind the CStaking sequence reader and Wei error exits in one build."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
tree = runpy.run_path(str(ITEMS/"RE-008-staking-cstaking-drop-tree/verify.py"))
wei = runpy.run_path(str(ITEMS/"RE-008-staking-wei-reader/verify.py"))
state, visitors, sha, shared = (wei[k] for k in ("state", "visitors", "sha", "shared"))
PARENT, NEXT, PEEK, ERROR, DROP = 0x1e91e20, 0x1d71840, 0x1d75420, 0x1d77b20, 0x1daeb80
PREDICT = {
    NEXT: [0x1dbe700, 0x1eb1650],
    PEEK: [0x5c56920, 0x64e0b08, 0x64c24e0, 0x64df520, DROP, 0x63f0a50, 0x64df4c0],
    ERROR: [0x5c56920, 0x64e0b08, DROP, 0x63f0a50, 0x64df4c0],
}
GOT = {0x64e0b08: ("6syntax", 0x5c54800), 0x64df520: ("panic_const_add_overflow", 0x1681da0),
       0x64df4c0: ("panic_in_cleanup", 0x1680cab)}


def run(t, folder):
    drops = tree["run"](t, folder)
    saved = json.loads((ITEMS/"RE-008-staking-cstaking-drop-tree/records.json").read_text())
    assert drops["records"] == saved["records"] and drops["metrics"] == saved["metrics"]
    old = json.loads((ITEMS/"RE-008-staking-wei-reader/records.json").read_text())
    _, funcs, defs = wei["p"]["load"](folder)
    parent = funcs[drops["caller"]["symbol"]]
    assert parent[1][1].hex() == saved["caller"]["source"]
    reader, = [(o, f) for n, (o, f) in funcs.items() if "3WeiNtNt" in n and "11deserializeQ" in n
               and "7StrRead" in n and "L1Map" not in n and "6option" not in n]
    assert reader[1][1].hex() == old["candidate"]
    locations, bodies, edges = {}, {}, []

    def data(o, s, dest, line, col):
        def refer(o, s, d):
            if not o.referent(s, 0):
                o, s = defs[s.name]
            sec, pos, _ = o.referent(s, d)
            return o, sec, pos
        o, j, pos = refer(o, s, 0)
        blob = o.bytes(j)[pos:pos+24]
        k, ref, add = o.relocs[j][pos]
        owner, sec, at = refer(o, ref, add)
        path = old["data"]["0x6437760"]["path"].encode()
        assert k == 1 and blob == struct.pack("<QQII", 0, len(path), line, col)
        assert blob == t.read(dest, 24)
        assert path == owner.bytes(sec)[at:at+len(path)] == t.read(t.rel[dest], len(path))
        locations[hex(dest)] = [hex(t.rel[dest]), path.decode(), blob.hex()]

    def visit(a, name):
        if hex(a) in bodies:
            assert bodies[hex(a)]["symbol"] == name
            return
        o, f = funcs[name]
        _, code, fields, sec, pos = f
        mask = shared["helper"](t, a, f)
        assert mask["qualified"] and pos == 0 and t.fde[a] == a+len(code)
        native = t.read(a, len(code))
        assert not visitors.matches(code[:-1], native, mask["fields"])
        assert not visitors.matches(code, t.read(a+1, len(code)), mask["fields"])
        assert not visitors.matches(code, bytes([native[0]^1])+native[1:], mask["fields"])
        row = dict(address=hex(a), end=hex(t.fde[a]), source=code.hex(), symbol=name,
                   raw_equal=sum(i == j for i, j in zip(native, code)),
                   unwind=tree["frame"](t, a, o, sec), **mask)
        bodies[hex(a)] = row
        if a not in PREDICT:
            return
        placed = bytearray(code)
        for ref, (x, k, s, d), dest in zip(mask["fields"], fields, PREDICT[a], strict=True):
            child = wei["symbol"](o, s)
            assert d == -4 and code[x:x+4] == bytes(4)
            assert visitors.rel(t, a+x) == dest
            struct.pack_into("<i", placed, x, dest+d-a-x)
            ref.update(destination=hex(dest), symbol=child)
            if k == 9:
                token, to = GOT[dest]
                assert token in child and t.rel[dest] == to
            elif k == 2:
                assert dest == 0x64c24e0
                data(o, s, dest, 580, 59)
            else:
                assert k == 4 and code[x-1] == 232
                if dest == DROP:
                    assert child in [r[1] for r in drops["symbols"][hex(DROP)]]
                elif dest == 0x5c56920:
                    assert "17position_of_index" in child
                elif dest == 0x63f0a50:
                    assert child == "_Unwind_Resume"
                else:
                    assert ("VoteTrackerInner" if dest == 0x1eb1650 else "has_next_element") in child
                    visit(dest, child)
        assert placed == native
        for x, *_ in fields:
            placed[x] ^= 1
            assert placed != native and visitors.matches(code, placed, mask["fields"])
            placed[x] ^= 1
        row["placed_sha256"] = sha(placed)

    for pc, off, dest in [(0x1e91eac, 0x8d, PEEK), (0x1e927f1, 0x9d2, NEXT),
                          (0x26fd73e, 0x8f, PEEK), (0x26fdb2d, 0x44d, ERROR),
                          (0x26fdbc8, 0x508, PEEK), (0x26fdbee, 0x52d, 0x6437760)]:
        base = PARENT if pc < 0x2000000 else wei["A"]
        o, f = parent if base == PARENT else reader
        q = shared["instructions"](t, base)[pc]
        assert visitors.rel(t, pc+q.size-4) == dest
        if base == PARENT:
            assert pc+q.size-4 == base+off
        k, s, d = next((k, s, d) for x, k, s, d in f[2] if x == off)
        name = wei["symbol"](o, s)
        assert d == -4
        if dest == 0x6437760:
            assert k == 2 and q.mnemonic == "lea"
            data(o, s, dest, 570, 9)
        else:
            assert k == 4 and q.bytes[0] == f[1][off-1] == 232
            visit(dest, name)
        edges.append([hex(pc), q.bytes.hex(), off, hex(dest), name])
    for a in (PEEK, ERROR):
        assert old["misses"][hex(a)]["length"] == 207
        assert old["misses"][hex(a)]["target_sha256"] == bodies[hex(a)]["target_sha256"]
    return dict(target_sha256=state.SHA, edges=edges, locations=locations, bodies=bodies,
                prior_tree=drops["metrics"], wei=sha(reader[1][1]), parent=sha(parent[1][1]))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert args.builds[0].resolve() != args.builds[1].resolve()
    target = state.Target()
    report = run(target, args.builds[0])
    assert report == run(target, args.builds[1])
    data = (json.dumps(report, sort_keys=True, separators=(",", ":"))+"\n").encode()
    path = HERE/"records.json"
    if args.write:
        path.write_bytes(data)
    assert path.read_bytes() == data
    print("#115", state.SHA, "records.json", sha(data))
    for a, row in report["bodies"].items():
        print(a, row["end"], row["length"], row["raw_equal"], len(row["fields"]), "placed" if "placed_sha256" in row else "masked")
    print("Both builds agree, both read.rs Locations and all 77 drop records verified.")
