"""RE-008 #3928. Bind the CStaking Wei path to the StrRead visitor and error helpers."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
p = runpy.run_path("research/work-items/RE-008-staking-epoch-json/verify.py")
state, visitors, sha, shared = (p[k] for k in ("state", "visitors", "sha", "shared"))
A, SEQ, I64, EXPECT = 0x26fd6c0, 0x25cdf70, 0x25cdda0, 0x25eba20
VT = 0x6431d50
DATA = {
    0x453aa0: struct.pack("<QQ", 1, 0),
    0x43df38: b"\x03u64\xc0\x0c for WeiPriv\0",
    0x448f62: b"\x0einvalid value \xc0\x1e for WeiPriv when visiting i64\0",
    VT: struct.pack("<QQQQ", 0, 0, 1, 0),
}
# Every field of these functions, in object order. Addresses are taken from #115.
LINKS = {
    SEQ: [0x1dbe700, 0x1d772e0, 0x1dbe700, 0x1d75560, VT, 0x2cf1300],
    I64: [0x64e0bc8, 0x448f62, 0x64df6e8, 0x2e324f0],
    EXPECT: [0x453aa0, 0x24a7c50, 0x43df38, 0x64df6e8, 0x64df4a0, 0x64df4a0, 0x63f0a50],
    0x24a7c50: [0x64df720],
    0x26ab310: [0x64df4a0, 0x26ae520, 0x64df4a0, 0x64df4a0, 0x63f0a50],
    0x26ae520: [0x64df4a0]*4+[0x63f0a50],
}
# Field offsets in the unequal 1498-byte object. No shared mask on the reader.
PAIR = {
    0x8f: 0x1d75420, 0xc4: 0x1d76380, 0xf5: 0x5f3ae4, 0x13a: SEQ, 0x15f: 0x1d77cf0,
    0x1a1: 0x64e08f8, 0x1f1: 0x1d76380, 0x310: VT, 0x320: 0x64e0900, 0x342: 0x1d77b70,
    0x353: None, 0x44d: 0x1d77b20, 0x47a: 0x64df4a0, 0x493: VT, 0x4a3: 0x64e0900,
    0x4b2: I64, 0x4bd: 0x26ae520, 0x4cd: 0x64df4a0, 0x4db: 0x2cf8390, 0x508: 0x1d75420,
    0x52d: 0x6437760, 0x533: 0x64df520, 0x53a: 0x6437990, 0x540: 0x64df848,
    0x547: 0x64379a8, 0x54d: 0x64df848, 0x554: 0x6437990, 0x55a: 0x64df520,
    0x563: 0x64379a8, 0x569: 0x64df520, 0x57e: 0x64df4a0, 0x586: 0x63f0a50,
    0x596: 0x26ab310, 0x5a6: 0x26ab310, 0x5b8: 0x26ab310, 0x5c8: 0x26ab310,
    0x5d0: 0x63f0a50, 0x5d6: 0x64df4c0,
}


def symbol(o, s):
    return s.name or o.sections[s["st_shndx"]].name.removeprefix(".text.")


def run(t, root):
    _, funcs, defs = p["load"](root)
    parent, = [f for n, (o, f) in funcs.items() if all(x in n for x in ("8CStaking", "9visit_map", "7StrRead"))]
    name, = [s.name for x, k, s, d in parent[2] if k == 4 and "3WeiNtNt" in s.name]
    assert "11deserializeQ" in name and "7StrRead" in name
    obj, fn = funcs[name]
    assert len(fn[1]) == 1498 and t.fde[A] == 0x26fdcc8
    hdr = t.sec[".eh_frame_hdr"][0]
    start, off = struct.unpack("<ii", t.read(hdr+12+8*t.starts.index(A), 8))
    fde = hdr+off
    assert hdr+start == A == visitors.rel(t, fde+8)-4
    assert fde == 0x113292c and visitors.rel(t, fde+17)-4 == 0x230730
    assert t.read(fde+12, 5) == struct.pack("<IB", 1544, 4)
    callers = {}
    for a, pc in [(0x1d793e0, 0x1d7ad61), (0x1d7f620, 0x1d82c13), (0x22aaec0, 0x22aaf8e),
                  (0x279e6e0, 0x279e866)]:
        q = shared["instructions"](t, a)[pc]
        assert q.bytes[0] == 232 and visitors.rel(t, pc+1) == A
        callers[hex(pc)] = [hex(a), hex(t.fde[a]), q.bytes.hex()]

    records, data, misses, bindings = {}, {}, {}, {}

    def refer(o, s, d):
        if not o.referent(s, 0):
            o, s = defs[s.name]
        j, pos, _ = o.referent(s, d)
        return o, j, pos

    def datum(o, sym, dest):
        o, j, pos = refer(o, sym, 0)
        expected = DATA[dest]
        raw = o.bytes(j)[pos:pos+len(expected)]
        assert raw == expected == t.read(dest, len(expected))
        assert not any(dest+i in t.rel for i in range(len(raw)) if dest+i != VT+24)
        row = dict(raw=raw.hex())
        if dest == VT:
            (off, (kind, method, add)), = o.relocs[j].items()
            assert (off-pos, kind, add) == (24, 1, 0)
            assert "7WeiPriv" in method.name and "8Expected3fmt" in method.name
            assert t.rel[dest+24] == EXPECT
            row.update(method=method.name, target=hex(EXPECT))
            visit(EXPECT, method.name)
        assert data.setdefault(hex(dest), row) == row

    def visit(a, n):
        assert bindings.setdefault(n, a) == a
        if hex(a) in records:
            assert records[hex(a)]["symbol"] == n
            return
        o, f = funcs[n]
        _, code, fields, sec, pos = f
        result = shared["helper"](t, a, f)
        if not result["qualified"]:
            assert a in (0x1d75420, 0x1d77b20)
            misses[hex(a)] = dict(symbol=n, **result)
            return
        raw = t.read(a, len(code))
        mask = result["fields"]
        assert pos == 0 and len(code) == t.fde[a]-a
        assert not visitors.matches(code, t.read(a+1, len(code)), mask)
        assert not visitors.matches(code[:-1], raw, mask)
        assert not visitors.matches(code, bytes([raw[0]^1])+raw[1:], mask)
        frame = visitors.unwind(t, a, o, sec)
        row = dict(address=hex(a), end=hex(t.fde[a]), symbol=n, code=code.hex(), unwind=frame,
                   raw_equal=sum(i == j for i, j in zip(raw, code)), **result)
        records[hex(a)] = row
        placed = bytearray(code)
        for i, (x, k, s, d) in enumerate(fields):
            assert k in (2, 4, 9) and d == -4 and code[x:x+4] == bytes(4)
            dst = visitors.rel(t, a+x)
            child = symbol(o, s)
            mask[i].update(destination=hex(dst), symbol=child)
            if a not in LINKS:
                continue
            assert dst == LINKS[a][i]
            struct.pack_into("<i", placed, x, LINKS[a][i]+d-a-x)
            if dst in DATA:
                assert k == 2
                datum(o, s, dst)
            elif dst == 0x64df4a0:
                assert k == 9 and child == "_rjem_sdallocx" and t.rel[dst] == 0x635de30
            elif dst == 0x63f0a50:
                assert k == 4 and child == "_Unwind_Resume" and t.read(dst, 2) == b"\xff\x25"
                assert visitors.rel(t, dst+2) == 0x64ee178
            else:
                va = t.rel[dst] if k == 9 else dst
                mask[i]["helper"] = hex(va)
                visit(va, child)
        if a in LINKS:
            assert len(fields) == len(LINKS[a]) and placed == raw
            for x, *_ in fields:
                placed[x] ^= 1
                assert visitors.matches(code, placed, mask) and placed != raw
                placed[x] ^= 1
            row.update(placed_sha256=sha(placed))

    ops = shared["instructions"](t, A)
    observed = {}
    for pc, q in ops.items():
        if q.mnemonic == "call" or "rip" in q.op_str:
            dest = visitors.rel(t, pc+q.size-4)
            observed[hex(pc)] = [q.bytes.hex(), hex(dest)]
    assert observed["0x26fd7e8"][1] == hex(SEQ) and observed["0x26fd8d8"][1] == hex(I64)
    counts = Counter(int(row[1], 16) for row in observed.values())
    assert counts == Counter(PAIR.values()) - Counter([None]) + Counter({0x26ae520: 1, 0x64df4a0: 2})
    assert [x for x, *_ in fn[2]] == list(PAIR)
    paired = []
    for x, k, s, d in fn[2]:
        dest = PAIR[x]
        label = symbol(obj, s)
        assert d == -4 and k in (2, 4, 9)
        paired.append([x, k, label, hex(dest) if dest else None])
        if not dest:
            assert "drop_in_place" in label and len(funcs[label][1][1]) == 103
        elif dest == VT:
            datum(obj, s, dest)
        elif k == 2:
            o, j, pos = refer(obj, s, 0)
            if dest == 0x5f3ae4:
                assert len(o.bytes(j)) == 132 and sorted(o.relocs[j]) == list(range(0, 132, 4))
                jumps = []
                for off, (kind, ref, add) in sorted(o.relocs[j].items()):
                    target = dest+struct.unpack("<i", t.read(dest+off, 4))[0]
                    assert target in ops and kind == 2 and ref["st_shndx"] == fn[3]
                    jumps.append([ref["st_value"]+add-off, hex(target)])
                assert len(set(map(tuple, jumps))) == len(set(y for _, y in jumps)) == len(set(x for x, _ in jumps)) == 6
            else:
                blob = o.bytes(j)[pos:pos+24]
                kind, ref, add = o.relocs[j][pos]
                owner, sec, at = refer(o, ref, add)
                size = int.from_bytes(blob[8:16], "little")
                path = owner.bytes(sec)[at:at+size]
                assert kind == 1 and path == t.read(t.rel[dest], size)
                native = t.read(dest, 24)
                assert (blob == native) == (dest != 0x6437760)
                if blob != native:
                    assert blob[:16] == native[:16] and struct.unpack("<II", blob[16:]) == (597, 9)
                    assert struct.unpack("<II", native[16:]) == (570, 9)
                data[hex(dest)] = dict(path=path.decode(), compiled=blob.hex(), target=native.hex())
        elif dest not in (0x64df4a0, 0x63f0a50):
            if dest in (SEQ, I64):
                assert "7WeiPriv" in label and ("9visit_seq" if dest == SEQ else "9visit_i64") in label
            visit(t.rel[dest] if k == 9 and dest != SEQ else dest, label)

    assert ops[0x26fd8cd].mnemonic == "jns" and int(ops[0x26fd8cd].op_str, 16) == 0x26fd828
    assert ops[0x26fd8ca].op_str == "r14, r14"
    special = {"[": (0x102, 0x26fd7b2), "f": (0x242, 0x26fd8e2), "n": (0x3d4, 0x26fda9b),
               "t": (0x35c, 0x26fda26), "{": (0x2da, 0x26fd97a)}
    for i, (x, y) in enumerate(jumps):
        assert (x, int(y, 16)) == special.get(chr(91+i), (0x1d5, 0x26fd87f))

    # Equivalent encodings in the assigned range must fail the data binding.
    for addr, field, count in [(SEQ, 0x98, 11), (I64, 0x19, 7), (EXPECT, 0x25, 7)]:
        r = records[hex(addr)]
        code = bytes.fromhex(r["code"])
        twins = {hex(b): hex(visitors.rel(t, b+field)) for b in t.bylen[len(code)]
                 if 0x1400000 <= b < 0x2feb3b0 and visitors.matches(code, t.read(b, len(code)), r["fields"])}
        assert len(twins) == count and list(twins.values()).count(twins[hex(addr)]) == 1
        r["same_shape_data"] = twins
    assert visitors.rel(t, 0x25cdac0+0x98) == 0x6431d70
    assert t.rel[0x6431d70+24] != EXPECT
    assert set(misses) == {"0x1d75420", "0x1d77b20"}
    assert set(LINKS) == {int(a, 16) for a, r in records.items() if "placed_sha256" in r}
    return dict(target_sha256=state.SHA, callers=callers, start=A, end=t.fde[A], symbol=name,
                fde=hex(fde), lsda="0x230730", candidate=fn[1].hex(), target_sha=sha(t.read(A, t.fde[A]-A)), native_fields=observed,
                paired_fields=paired, switch=jumps, records=records, misses=misses, data=data)


def totals(rows):
    fields = sum(len(r["fields"]) for r in rows)
    size = sum(r["length"] for r in rows)
    return dict(bodies=len(rows), length=size, fields=fields, nonfield=size-4*fields,
                raw_equal=sum(r["raw_equal"] for r in rows),
                cfi=sum(len(r["unwind"]["cfi"])//2 for r in rows),
                lsda=sum(len(r["unwind"]["table"])//2 for r in rows))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("roots", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert args.roots[0].resolve() != args.roots[1].resolve()
    target = state.Target()
    result = run(target, args.roots[0])
    assert result == run(target, args.roots[1])
    rows = list(result["records"].values())
    assert len(rows) == len({r["address"] for r in rows}) == 23
    result["total"] = totals(rows)
    result["linked"] = totals([r for r in rows if "placed_sha256" in r])
    blob = (json.dumps(result, sort_keys=True, indent=1)+"\n").encode()
    path = HERE/"records.json"
    if args.write:
        path.write_bytes(blob)
    assert path.read_bytes() == blob
    print("RE-008 #3928 node #115 Linux x86-64", state.SHA)
    print("records.json", sha(blob))
    print("Two builds, helper comparison", result["total"])
    print("Subset with all fields placed from target observations", result["linked"])
    print("0x26fd6c0 unmatched, 1498 vs 1544. Mismatched error readers 0x1d75420, 0x1d77b20.")
    print("Boundary, opcode, data, masked displacement and unwind checks passed.")
