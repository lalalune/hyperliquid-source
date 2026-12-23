"""RE-008 #3928. Static CStaking ReadRefReader and copied-byte placement."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
tree = runpy.run_path(str(ITEMS / "RE-008-staking-cstaking-drop-tree/verify.py"))
seq = runpy.run_path(str(ITEMS / "RE-008-staking-cstaking-bytes/verify.py"))
state, v, sha = (tree[n] for n in ("state", "v", "sha"))
check = tree["profile"]["shared"]["helper"]
ROOT = 0x19123b0
SEQ = 0x1830030
TRACKER = 0x18bb790
INNER = 0x1aa4410
GOT = {slot: (key, addr) for key, (slot, addr) in seq["SLOTS"].items()}
GOT.update({0x64e3c18: ("any_num", 0x3410140), 0x64e2c10: ("any_num", 0x3416b40), 0x64dfca8: ("from_utf8", 0x16815e0),
            0x64df848: ("panic_const_sub_overflow", 0x1681e40)})
BASE = b"/home/ubuntu/hl/code_Mainnet/z_vendor/"
LOC = {0x641f9b0: (621, 17), 0x641f9c8: (569, 17), 0x641f9e0: (574, 61),
       0x641f9f8: (588, 17), 0x641fa10: (593, 61), 0x642e2b8: (1096, 17)}


def data(t, obj, sym, defs, funcs, dest, named):
    if dest == 0x24a7c50:
        assert "Display3fmt" in sym.name
        f = funcs[sym.name]
        row = check(t, dest, f)
        assert row["qualified"] and len(f[2]) == 1
        x, k, ref, add = f[2][0]
        slot = tree["visitors"].rel(t, dest+x)
        assert k == 9 and add == -4 and slot == 0x64df720 and slot in t.rel
        assert "9Formatter3pad" in ref.name and t.rel[slot] == 0x167fa70
        return dict(symbol=sym.name, callee=ref.name, source=f[1].hex(), slot=hex(slot), pointee=hex(t.rel[slot]))

    if not obj.referent(sym, 0):
        obj, sym = defs[sym.name]
    i, p, _ = obj.referent(sym, 0)
    literals = {0x45a108: b"name", 0x5cca80: b"hsc", 0x5c8d26: b"i",
                0x4325c4: b"\x0fmissing field `\xc0\x01`\0", 0x43351a: b"\x11duplicate field `\xc0\x01`\0"}
    if dest in literals:
        text = literals[dest]
        assert obj.bytes(i)[p:p+len(text)] == text == t.read(dest, len(text))
        return dict(value=text.hex())
    if dest in LOC or dest in (0x641ccb0, 0x641f8d0):
        kind, ref, add = obj.relocs[i][p]
        assert kind == 1
        if not obj.referent(ref, add):
            child, ref = defs[ref.name]
        else:
            child = obj
        j, pos, _ = child.referent(ref, add)
        if dest in LOC:
            text = BASE + (b"serde_core/src/de/value.rs" if dest == 0x642e2b8 else b"rmp-serde/src/decode.rs")
            value = struct.pack("<QQII", 0, len(text), *LOC[dest])
        elif dest == 0x641f8d0:
            text = b"struct RawSignatureTracker with 3 elements"
            if not named:
                wrong = b"struct VoteTrackerInner with 3 elements"
                assert child.bytes(j)[pos:pos+len(wrong)] == wrong
                assert obj.bytes(i)[p:p+16] == struct.pack("<QQ", 0, len(wrong)) != t.read(dest, 16)
                return dict(mismatch=wrong.decode())
            value = struct.pack("<QQ", 0, len(text))
        else:
            text = b"failed to fill whole buffer"
            value = struct.pack("<QQQ", 0, len(text), 37)
        assert obj.bytes(i)[p:p+len(value)] == value == t.read(dest, len(value)), (hex(dest), obj.bytes(i)[p:p+24])
        assert child.bytes(j)[pos:pos+len(text)] == text == t.read(t.rel[dest], len(text))
        assert text != t.read(t.rel[dest]+1, len(text))
        return dict(value=value.hex(), text=text.decode(), address=hex(t.rel[dest]))
    return seq["data"](t, obj, sym, defs, funcs, dest, seq["CASES"][0])


def table(t, obj, sym, section, ops, a, dest):
    ranges = [(225, 0), (18, 900)]
    if a == INNER:
        ranges.append((5, 972))
    size = sum(n*4 for n, _ in ranges)
    i, pos, _ = obj.referent(sym, 0)
    assert pos == 0 and obj.bytes(i) == bytes(size)
    assert sorted(obj.relocs[i]) == list(range(0, size, 4))
    out = bytearray(size)
    for x, (k, s, add) in obj.relocs[i].items():
        assert k == 2 and s["st_shndx"] == section
        base = max(b for _, b in ranges if b <= x)
        label = s["st_value"] + add - x + base
        assert a+label in ops
        struct.pack_into("<i", out, x, a+s["st_value"]+add-dest-x)
    assert out == t.read(dest, size)
    assert out != t.read(dest+4, size)
    for n, offset in ranges:
        for i in [offset, offset+4*(n-1)]:
            damaged = out.copy()
            damaged[i] ^= 1
            assert damaged != t.read(dest, size)
    return dict(raw=out.hex(), distinct=[len(set(struct.unpack_from(f"<{n}i", out, x)))
                                         for n, x in ranges])


def run(t, folder, named=True):
    tracker = "RawSignatureTracker" if named else "VoteTrackerInner"
    (so, sf), funcs, defs = seq["load"](folder)
    parents = [(n, f) for n, f in funcs.items() if "8CStaking" in n and "9any_inner" in n
               and "13ReadRefReader" in n and len(f[1]) > 8000]
    (name, parent), = parents
    po = defs[name][0]
    assert any(f is parent for f in po.funcs)
    assert t.fde[ROOT] == 0x1914762 and t.fde[SEQ] == 0x1831868
    records, data_refs, helpers, bindings = {}, {}, {}, {}
    pending = [(ROOT, po, parent), (SEQ, so, sf)]
    for a, obj, fn in pending:
        name, code, fields, section, pos = fn
        row = check(t, a, fn)
        assert row["qualified"] and pos == 0, (hex(a),len(code))
        native = t.read(a, len(code))
        ops = v.instructions(native, a)
        if a == INNER:
            assert t.fde[a] == 0x1aa5b70 and t.fde[a] in t.fde
        elif a == TRACKER:
            assert t.fde[a] == 0x18bb820 and t.fde[a] in t.fde
        else:
            assert t.read(t.fde[a], 1) == b"\xcc"
        assert [v.field(i)-a for i in ops.values() if i.mnemonic == "call" or "rip" in i.op_str
                or (i.bytes[0] == 233 and not a <= v.destination(i) < t.fde[a])] == [x for x,*_ in fields]
        placed = bytearray(code)
        row.update(source=code.hex(), symbol=name, unwind=tree["frame"](t, a, obj, section))
        for r, (x, k, s, add) in zip(row["fields"], fields, strict=True):
            assert code[x:x+4] == bytes(4)
            assert add == {(ROOT, 200): 896, (INNER, 239): 896, (INNER, 480): 968}.get((a, x), -4)
            dest = a+x+struct.unpack_from("<i", native, x)[0]-add
            sym = s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")
            assert bindings.setdefault(sym, dest) == dest, (sym,hex(dest))
            r.update(symbol=sym, destination=hex(dest))
            if k == 2:
                if dest in (0x4d08bc, 0x54aac8):
                    assert (a == ROOT and dest == 0x4d08bc and x in (138, 200)) or (
                        a == INNER and dest == 0x54aac8 and x in (161, 239, 480))
                    item = table(t, obj, s, section, ops, a, dest)
                else:
                    item = data(t, obj, s, defs, funcs, dest, named)
                assert data_refs.setdefault(hex(dest), item) == item
            elif k == 9:
                if sym == "memcpy":
                    assert dest == 0x64df508
                    r.update(seq["writers"].check_memcpy(t, dest))
                else:
                    token, callee = GOT[dest]
                    assert token in sym and t.rel[dest] == callee and callee in t.fde
                    r.update(pointee=hex(callee))
            else:
                assert k == 4
                if sym == "_Unwind_Resume":
                    assert dest == 0x63f0a50
                else:
                    assert dest in t.fde
                    child = funcs[sym] if not isinstance(s["st_shndx"], int) else next(
                        f for f in obj.funcs if f[0] == sym and f[3] == s["st_shndx"])
                    h = check(t, dest, child)
                    if dest == 0x1aa4410:
                        assert a == TRACKER and x == 43 and tracker in sym
                        unit = obj if isinstance(s["st_shndx"], int) else defs[sym][0]
                        pending.append((INNER, unit, child))
                    else:
                        h.pop("fields")
                    assert helpers.setdefault(hex(dest), h) == h
                    if dest == TRACKER:
                        assert a == ROOT and x == 0xf5c
                        if h["qualified"]:
                            assert tracker in child[0] and "NoVoter" in child[0]
                            unit = obj if isinstance(s["st_shndx"], int) else defs[sym][0]
                            pending.append((TRACKER, unit, child))
                        else:
                            h.update(source=child[1].hex(), symbol=sym)
                    if dest == SEQ:
                        assert a+x == 0x19129ff and sf is child
            struct.pack_into("<i", placed, x, dest+add-a-x)
        assert placed == native
        for x, *_ in fields:
            placed[x] ^= 1
            assert placed != native and tree["visitors"].matches(code, placed, row["fields"])
            placed[x] ^= 1
        for shift in (-1, 1):
            assert not tree["visitors"].matches(code, t.read(a+shift, len(code)), row["fields"])
        for q in [0, len(code)-1]:
            changed = placed.copy()
            changed[q] ^= 1
            assert changed != native
        assert not tree["visitors"].matches(code, native[:-1], row["fields"])
        row["raw_equal"] = sum(x == y for x, y in zip(native, code))
        records[hex(a)] = row
    return dict(target_sha256=state.SHA, records=records, data=data_refs, helpers=helpers)


def xrefs(t):
    evidence = {}
    for a, end, site, dest in [
        (0x1850600, 0x185f325, 0x185216e, ROOT),
        (0x18bc270, 0x18bc31e, 0x18bc293, ROOT),
        (0x182ac30, 0x1830022, 0x182b349, INNER),
        (ROOT, 0x1914762, 0x191330b, TRACKER),
        (TRACKER, 0x18bb820, 0x18bb7ba, INNER),
        (ROOT, 0x1914762, 0x191263c, 0x18a2700),
    ]:
        assert t.fde[a] == end and dest in t.fde
        ops = v.instructions(t.read(a, end-a), a)
        call = ops[site]
        assert call.bytes[0] == 232 and v.destination(call) == dest
        evidence[hex(site)] = [hex(a), hex(end), hex(dest), call.bytes.hex()]
        if a == 0x182ac30:
            key = json.loads((ITEMS/"RE-008-staking-cstaking-map/census.json").read_bytes())["records"][0]["keys"][9]
            assert key["key"] == "jvt" and key["reader"]+a == site
            entry = 0x4abcb4 + struct.unpack("<i", t.read(0x4abcb4+9*4, 4))[0]
            assert entry == key["arm"]+a and t.read(entry, len(key["raw"])//2).hex() == key["raw"]
            guard = ops[a+key["jump"]]
            assert guard.mnemonic == "jne" and int(guard.op_str, 16) == a+key["duplicate"]
            assert [q.mnemonic for pc, q in ops.items() if guard.address < pc <= site] == [
                "mov", "lea", "mov", "xor", "call"]
    return evidence


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("readers", nargs=2, type=Path)
    parser.add_argument("trees", nargs=2, type=Path)
    parser.add_argument("control", type=Path)
    parser.add_argument("unnamed", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert len({p.resolve() for p in args.readers+args.trees+[args.control, args.unnamed]}) == 6
    target = state.Target()
    result = run(target, args.readers[0])
    assert result == run(target, args.readers[1])
    assert set(result["records"]) == set(map(hex, [ROOT, SEQ, TRACKER, INNER]))
    assert result["data"]["0x4d08bc"]["distinct"] == [17, 9]
    assert result["data"]["0x54aac8"]["distinct"] == [17, 9, 5]
    assert len(result["helpers"]) == 86
    assert {k for k, v in result["helpers"].items() if not v["qualified"]} == {
        "0x182ac30", "0x18a2700", "0x24726c0", "0x24790c0", "0x18a6cb0", "0x2447f90"}
    result["xrefs"] = xrefs(target)
    control = run(target, args.control, False)
    assert all(result["data"][k] == v for k,v in control["data"].items())
    unnamed = run(target, args.unnamed, False)
    assert unnamed["data"]["0x641f8d0"] == {"mismatch": "struct VoteTrackerInner with 3 elements"}
    for key, row in result["records"].items():
        assert row["source"] == unnamed["records"][key]["source"]
    for key in [hex(ROOT), hex(SEQ)]:
        assert result["records"][key]["source"] == control["records"][key]["source"]
    before = control["helpers"]["0x18bb790"]
    assert not before["qualified"] and before["length"] == 173
    result["control"] = dict(tracker=before, diagnostic=unnamed["data"]["0x641f8d0"], hashes={k: v["source_sha256"] for k,v in control["records"].items()})
    validate = runpy.run_path(str(HERE/"cleanup.py"))["compare"]
    cleanup = validate(target, args.trees[0])
    assert cleanup == validate(target, args.trees[1])
    assert not set(result["records"]) & (set(cleanup["placements"]) | set(cleanup["shared"]))
    previous = json.loads((ITEMS/"RE-008-staking-cstaking-drop-tree/records.json").read_bytes())["records"]
    common = sorted(set(result["helpers"]) & (set(cleanup["placements"]) | set(cleanup["shared"])))
    assert len(common) == 20
    for addr in common:
        other = cleanup["placements"][addr] if addr in cleanup["placements"] else previous[addr]
        h = result["helpers"][addr]
        assert h["target_sha256"] == other["target_sha256"]
        assert (h["source_sha256"] == other["source_sha256"]) == h["qualified"]
    assert [a for a,h in result["helpers"].items() if a not in common and not h["qualified"]] == ["0x182ac30"]
    result["common"] = common
    result["cleanup"] = cleanup
    print("RE-008 staking #3928 node #115 Linux x86-64", state.SHA)
    for a, r in result["records"].items():
        kinds = Counter(f["kind"] for f in r["fields"])
        print(a, "bytes", r["length"], "raw", r["raw_equal"], "fields", sorted(kinds.items()), r["source_sha256"])
    print("491 table cells", result["data"]["0x4d08bc"]["distinct"],
          result["data"]["0x54aac8"]["distinct"], "locations", len(LOC))
    print("wrapper control 173 vs 144, alias control 39 vs 42 diagnostic bytes")
    print("wrong starts, truncations, changed endpoints and all placed field flips rejected")
    print("direct PLT32 helpers", len(result["helpers"]), "excluding _Unwind_Resume")
    for a,h in sorted(result["helpers"].items()):
        if not h["qualified"]:
            print("unmatched", a, h["length"], "vs", h["target_length"])
    print("alternate cleanup graph", cleanup["total"])
    print("separate addresses from JSON", cleanup["distinct"])
    blob = (json.dumps(result, sort_keys=True, separators=(",", ":"))+"\n").encode()
    path = HERE/"records.json"
    if args.write:
        path.write_bytes(blob)
    assert path.read_bytes() == blob
    print("records.json", sha(blob))


if __name__ == "__main__":
    main()
