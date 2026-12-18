"""RE-008 #3928. Compare the map and pair paths of validator_to_profile."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
tree = runpy.run_path("research/work-items/RE-008-staking-cstaking-drop-tree/verify.py")
p = tree["profile"]
state, visitors, shared, sha = (p[k] for k in ("state", "visitors", "shared", "sha"))
PARENT, MAP = 0x1e91e20, 0x2d782d0
PROFILE = 0x1f68480
PATH = {0x2793e30: "9visit_map", 0x28194a0: "9visit_seq", 0x1dba910: "next_value_seed",
        0x1dd0b30: "next_element_seed", PROFILE: "18deserialize_struct"}
LITERALS = {
    0x45a108: b"name", 0x5d4bf1: b"node_ip", 0x5d1df8: b"description",
    0x5d4bf8: b"delegations_disabled", 0x5d4c0c: b"commission_bps", 0x5d4c1a: b"signer",
    0x452700: b"delegations_disa", 0x455390: b"bled"+bytes(12), 0x5f7454: b"duplicate key",
    **{a: shared["LITERALS"][a] for a in (0x4325c4, 0x43351a)},
}


def run(t, folder):
    _, funcs, defs = p["load"](folder)
    objects = list(dict.fromkeys(o for o, _ in funcs.values()))
    bodies, helpers, data, bindings = {}, {}, {}, {}

    def define(o, s):
        if isinstance(s["st_shndx"], int):
            return o, s
        return defs[s.name]

    def function(o, s):
        o, s = define(o, s)
        j = s["st_shndx"]
        name = s.name or o.sections[j].name.removeprefix(".text.")
        f, = [f for f in o.funcs if f[3] == j and f[0] == name]
        assert s["st_value"] == f[4] == 0
        return o, f

    def compare(a, o, f):
        key = hex(a)
        assert bindings.setdefault((o, f[3], f[0]), a) == a, (f[0], key)
        code = f[1]
        native = t.read(a, t.fde[a]-a)
        mask = shared["helper"](t, a, f)
        row = dict(object_index=objects.index(o), section=f[3], symbol=f[0], source=code.hex(), **mask)
        if mask["qualified"]:
            assert not visitors.matches(code, native[:-1], mask["fields"])
            assert not visitors.matches(code, t.read(a+1, len(native)), mask["fields"])
            assert not visitors.matches(code, bytes([native[0]^1])+native[1:], mask["fields"])
            row["raw_equal"] = sum(x == y for x, y in zip(native, code))
            row["unwind"] = tree["frame"](t, a, o, f[3])
        if a in PATH:
            assert mask["qualified"] and PATH[a] in f[0] and "17CValidatorProfile" in f[0]
            assert "7StrRead" in f[0]
            if key in bodies:
                assert bodies[key]["object_index"] == objects.index(o) and bodies[key]["section"] == f[3]
                assert bodies[key]["symbol"] == f[0] and bodies[key]["source"] == code.hex()
                return
            bodies[key] = row
            place(a, o, f, row)
        else:
            assert helpers.setdefault(key, row) == row

    def datum(a, sec, o, s, dst):
        owner, sym = define(o, s)
        j, pos, _ = owner.referent(sym, 0)
        raw = owner.bytes(j)
        if dst in LITERALS:
            z = LITERALS[dst]
            assert raw[pos:pos+len(z)] == z == t.read(dst, len(z))
            return dict(literal=z.hex())
        if dst == 0x5d1af4:
            assert a == PROFILE and owner is o and pos == 0 and raw == bytes(68)
            labels = []
            for x in range(0, 68, 4):
                kind, ref, d = o.relocs[j][x]
                pc = a+ref["st_value"]+d-x
                assert kind == 2 and ref["st_shndx"] == sec
                assert pc == dst+struct.unpack("<i", t.read(dst+x, 4))[0]
                assert pc in ops
                labels.append(hex(pc))
            return dict(destinations=labels)
        assert pos == 0 and raw == t.read(dst, len(raw))
        (off, (kind, ref, d)), = owner.relocs[j].items()
        assert kind == 1
        va = t.rel[dst+off]
        r = dict(raw=raw.hex(), pointer=hex(va))
        if off == 24:
            assert len(raw) == 32 and d == 0 and "8Expected3fmt" in ref.name
            assert va in (0x26a13d0, 0x27732b0, 0x5c4f180)
            r["method"] = ref.name
            if va != 0x5c4f180:
                compare(va, *function(owner, ref))
        else:
            assert off == 0 and len(raw) in (16, 24)
            provider, label = define(owner, ref)
            b, start, _ = provider.referent(label, d)
            size = int.from_bytes(raw[8:16], "little")
            text = provider.bytes(b)[start:start+size]
            assert text == t.read(va, size)
            if len(raw) == 16:
                assert text == b"struct CValidatorProfile with 6 elements"
            else:
                assert text.endswith((b"/read.rs", b"/de.rs"))
                r["line_column"] = list(struct.unpack_from("<II", raw, 16))
            r["text"] = text.decode()
        return r

    def place(a, o, f, row):
        code = f[1]
        placed = bytearray(code)
        native = t.read(a, len(code))
        fields = row["fields"]
        instructions = tree["v"].instructions(native, a)
        for info, (x, kind, s, d) in zip(fields, f[2], strict=True):
            assert code[x:x+4] == bytes(4) and d == -4
            dest = visitors.rel(t, a+x)
            q, = [q for q in instructions.values() if q.address+q.size-4 == a+x]
            assert tree["v"].destination(q) == dest
            info.update(destination=hex(dest), instruction=q.bytes.hex())
            struct.pack_into("<i", placed, x, dest-a-x-4)
            if kind == 2 and dest != 0x24a7c50:
                r = datum(a, f[3], o, s, dest)
                assert data.setdefault(hex(dest), r) == r
                continue
            assert kind in (2, 4, 9)
            if kind == 9:
                dest = t.rel[dest]
                info["pointee"] = hex(dest)
            if dest in (0x635de30, 0x63f0a50):
                assert s.name == ("_rjem_sdallocx" if kind == 9 else "_Unwind_Resume")
                info["symbol"] = s.name
                continue
            obj, fn = function(o, s)
            info["symbol"] = fn[0]
            if dest >= 0x2feb3b0:
                assert any(v in fn[0] for v in ("grow_one", "parse_str"))
                continue
            assert 0x1400000 <= dest
            compare(dest, obj, fn)
        assert placed == native
        for x, *_ in f[2]:
            placed[x] ^= 1
            assert placed != native and visitors.matches(code, placed, fields)
            placed[x] ^= 1
        row["placed_sha256"] = sha(placed)

    ops = shared["instructions"](t, PROFILE)
    assert [a for a, q in ops.items() if "0x2710" in q.op_str] == [0x1f68fd7, 0x1f69494]
    (root, f), = [(o, f) for n, (o, f) in funcs.items() if all(k in n for k in
                   ("7StrRead", "18deserialize_struct", "8CStaking"))]
    assert shared["helper"](t, PARENT, f)["qualified"]
    assert visitors.rel(t, 0x1e92489) == MAP and t.read(0x1e92488, 1) == b"\xe8"
    s, = [s for x, k, s, d in f[2] if (x, k, d) == (0x669, 4, -4)]
    o, parent = function(root, s)
    assert "17CValidatorProfile" in parent[0] and "5L1Map" in parent[0]
    miss = shared["helper"](t, MAP, parent)
    assert not miss["qualified"]
    sites = {}
    for dst, offset in ((0x28194a0, 0xf1), (0x2793e30, 0x235)):
        assert visitors.rel(t, MAP+offset+1) == dst and t.read(MAP+offset, 1) == b"\xe8"
        (x, k, s, d), = [r for r in parent[2] if PATH[dst] in (r[2].name or o.sections[r[2]["st_shndx"]].name)]
        sites[hex(dst)] = [hex(MAP+offset), x, k]
        compare(dst, *function(o, s))
    assert set(bodies) == {hex(k) for k in PATH}
    copy, other = (helpers[k] for k in ("0x1db4230", "0x27831b0"))
    assert copy["object_index"] != other["object_index"]
    assert copy["source"] == other["source"] and copy["symbol"] == other["symbol"]
    assert copy["target_sha256"] != other["target_sha256"]
    assert set(data) >= {hex(k) for k in LITERALS}
    for src, at, dst in [(0x2793e30, 0x13e, 0x1dba910), (0x28194a0, 0xe2, 0x1dd0b30),
                         (0x1dba910, 0x98, PROFILE), (0x1dd0b30, 0x2f0, PROFILE)]:
        r, = [f for f in bodies[hex(src)]["fields"] if f["offset"] == at]
        assert r["destination"] == hex(dst) and r["symbol"] == bodies[hex(dst)]["symbol"]
        assert r["kind"] == 4 and r["instruction"].startswith("e8")
    misses = {a for a, r in helpers.items() if not r["qualified"]}
    assert misses == {"0x26fd470", "0x2daddc0"}
    return dict(target_sha256=state.SHA, parent=miss, sites=sites, bodies=bodies, helpers=helpers, data=data)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert args.builds[0].resolve() != args.builds[1].resolve()
    t = state.Target()
    r = run(t, args.builds[0])
    assert r == run(t, args.builds[1])
    blob = (json.dumps(r, sort_keys=True, separators=(",", ":"))+"\n").encode()
    path = HERE/"records.json"
    if args.write:
        path.write_bytes(blob)
    assert path.read_bytes() == blob
    print("#115", state.SHA, "records.json", sha(blob))
    for group in ("bodies", "helpers"):
        rows = [v for v in r[group].values() if v["qualified"]]
        print(group, len(rows), "of", len(r[group]), "bytes", sum(v["length"] for v in rows),
              "raw", sum(v["raw_equal"] for v in rows), "fields", sum(len(v["fields"]) for v in rows))
    for a, row in r["bodies"].items():
        print(a, row["length"], row["raw_equal"], len(row["fields"]), row["unwind"]["fde"])
    for a, row in dict(r["helpers"], parent=r["parent"]).items():
        if not row["qualified"]:
            print("unequal", a, row["length"], row["target_length"])
