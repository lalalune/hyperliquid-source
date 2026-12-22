"""RE-008 #3928. Compare the two placements of the same Rust destructor graph."""
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
OLD = Path("research/work-items/RE-008-staking-cstaking-drop-tree")
tree = runpy.run_path(str(OLD/"verify.py"))
state, sha, visitors = (tree[k] for k in ("state", "sha", "visitors"))


def compare(t, folder):
    # Validate the original compilation, including every global and local edge.
    original = tree["run"](t, folder)
    assert original == json.loads((OLD/"records.json").read_bytes())
    objects = state.objects(folder/"x86_64-unknown-linux-gnu/release/deps", "alt_state_decode")
    cache = {}
    assigned, symbols, rows = {}, {}, {}
    def visit(old, a):
        if old in assigned:
            assert assigned[old] == a
            return
        assert a not in assigned.values() and 0x1400000 <= a < 0x2feb3b0
        assigned[old] = a
        row = original["records"][old]
        assert t.fde[a]-a == row["length"]
        code = bytes.fromhex(row["source"])
        native = t.read(a, len(code))
        assert visitors.matches(code, native, row["fields"])
        assert not visitors.matches(code, t.read(a+1, len(code)), row["fields"])
        assert not visitors.matches(code, native[:-1], row["fields"])
        for ix, name, edges in original["symbols"][old]:
            assert name not in symbols
            symbols[name] = a
            if ix not in cache:
                cache[ix] = state.Obj(objects[ix])
            obj = cache[ix]
            f, = (f for f in obj.funcs if f[0] == name)
            assert f[1] == code and not f[4]
            unwind = tree["frame"](t, a, obj, f[3])
            assert unwind["source_fde"] == row["unwind"]["source_fde"]
            assert unwind["table"] == row["unwind"]["table"]
        calls = tree["indirect_calls"](native, a)
        assert len(calls) == len(row["calls"])
        fields = []
        linked = bytearray(code)
        for r in row["fields"]:
            pos = r["offset"]
            assert r["addend"] == -4 and code[pos:pos+4] == bytes(4)
            dest = visitors.rel(t, a+pos)
            if r["destination"] in original["records"]:
                assert r["kind"] == 4
                visit(r["destination"], dest)
            else:
                assert dest == int(r["destination"], 16)
            struct.pack_into("<i", linked, pos, dest-4-a-pos)
            fields.append([pos, r["kind"], hex(dest)])
        assert linked == native
        for pos, _, _ in fields:
            linked[pos] ^= 1
            assert linked != native and visitors.matches(code, linked, row["fields"])
            linked[pos] ^= 1
        rows[hex(a)] = dict(original=old, length=len(code), source_sha256=sha(code),
                            target_sha256=sha(native), raw=sum(x==y for x,y in zip(code,native)),
                            unwind=unwind, calls=calls, fields=fields)
    visit("0x1db02e0", 0x18a2700)
    assert len(assigned) == 75 and len(symbols) == 82
    changed = {a: row for a, row in rows.items() if a != row["original"]}
    assert len(changed) == 16
    for a, row in rows.items():
        for ix, name, edges in original["symbols"][row["original"]]:
            assert symbols[name] == int(a, 16)
            for edge, dest in zip(edges, (d for _, k, d in row["fields"] if k == 4), strict=True):
                assert int(dest, 16) == (0x63f0a50 if edge == "_Unwind_Resume" else symbols[edge])
    # Reuse of the source does not permit reuse of the linked call displacement.
    for a, row in changed.items():
        peer = int(row["original"], 16)
        raw = t.read(peer, row["length"])
        assert visitors.matches(raw, t.read(int(a,16), len(raw)), original["records"][hex(peer)]["fields"])
        assert sha(raw) != row["target_sha256"]
    def count(group):
        return dict(fdes=len(group), size=sum(r["length"] for r in group.values()),
                    raw=sum(r["raw"] for r in group.values()),
                    fields=dict(Counter(str(k) for r in group.values() for _, k, _ in r["fields"])),
                    registers=sum(len(r["calls"]) for r in group.values()))
    return dict(target_sha256=state.SHA, input_sha256=sha((OLD/"records.json").read_bytes()),
                shared=sorted(rows.keys()-changed.keys()), placements=changed,
                distinct=count(changed), total=count(rows))
