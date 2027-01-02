"""RE-001 #3906. Follow local cleanup relocations from the byte sequence visitor."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import runpy
import struct
import sys

items = Path(__file__).resolve().parents[1]
frames = runpy.run_path(str(items / "RE-008-staking-byte-sequences/census.py"))
state = frames["state"]
VISITOR, ROW, OUTER, VECTOR = 0x376b890, 0x36d35d0, 0x36d4b30, 0x3da4ed0
TX, BLOB, AUTH, BUFFER = 0x3d85960, 0x3d93690, 0x3d93750, 0x43c7d00
TUPLE, COLLECT, CUSTOM = 0x380a170, 0x3cc3be0, 0x30466c0
EDGES = {
    VISITOR: {267: TUPLE, 457: COLLECT, 586: VECTOR, 636: CUSTOM, 716: ROW, 739: OUTER},
    COLLECT: {140: VECTOR, 231: 0x387ac80, 284: 0x4565de0, 372: 0x4373f50,
              410: 0x3cfd090, 431: 0x3d00d30},
    0x387ac80: {23: 0x3d77440, 202: 0x357f3a0, 246: VECTOR, 316: 0x4373f50,
                368: 0x38f12d0, 431: 0x38f12d0},
    0x4565de0: {364: 0x4522ba0},
    0x3cfd090: {8: VECTOR},
    0x38f12d0: {8: VECTOR},
    0x3d00d30: {8: 0x458eff0},
    0x458eff0: {241: TX, 449: TX, 528: TX, 640: TX},
    0x357f3a0: {433: 0x3655380, 1121: 0x3d63250, 1201: TX, 1372: 0x3524250,
                1544: 0x34a70c0, 1584: TX, 1664: 0x34a3810, 1685: 0x34a3810,
                1695: 0x34aa960},
    OUTER: {8: VECTOR},
    ROW: {49: TX, 145: TX},
    VECTOR: {113: TX, 208: TX, 337: TX, 400: TX, 413: BUFFER},
    TX: {240: BLOB, 406: AUTH},
}


def digest(b):
    return sha256(b).hexdigest()


def symname(obj, sym):
    return sym.name or obj.sections[sym["st_shndx"]].name.removeprefix(".text.")


def compare(t, a, obj, fn):
    name, b, fields, sec, pos = fn
    if not (pos == 0 and obj.bytes(sec) == b):
        raise AssertionError()
    native = t.read(a, t.fde[a]-a)
    label = state.demangle([name])[0].split(".llvm.")[0]
    result = [hex(a), hex(t.fde[a]), label, len(b), digest(b), digest(native)]
    if len(b) != len(native):
        return False, result
    mask = state.rows_for(fn)

    def check(data):
        return state.byte_progress.compare(b, data, mask)

    stats = check(native)
    if not stats["relocation_qualified"]:
        return False, result + [stats["non_relocation_difference_offsets"]]
    if not (not state.operand_check(t, obj, fn, a)[1]):
        raise AssertionError()
    frame = frames["unwind"](t, a, obj, sec)
    if not (not check(bytes([native[0] ^ 1]) + native[1:])["relocation_qualified"]):
        raise AssertionError()
    if not (not check(t.read(a+1, len(b)))["relocation_qualified"]):
        raise AssertionError()
    # A redirect to another real cleanup survives the byte mask.
    if a == VISITOR:
        for off, wrong in [(716, OUTER), (739, ROW)]:
            redirected = bytearray(native)
            struct.pack_into("<i", redirected, off, wrong-a-off-4)
            if not (check(bytes(redirected))["relocation_qualified"]):
                raise AssertionError()
            if not (a+off+4+struct.unpack_from("<i", redirected, off)[0] != EDGES[a][off]):
                raise AssertionError()
    bindings = []
    for off, kind, sym, add in fields:
        if not (kind in (2, 4, 9) and add == -4):
            raise AssertionError()
        field = a+off
        dest = frames["rel"](t, field)
        altered = bytearray(native)
        altered[off] ^= 1
        if not (check(bytes(altered))["relocation_qualified"]):
            raise AssertionError()
        if not (field+4+struct.unpack_from("<i", altered, off)[0] != dest):
            raise AssertionError()
        target = t.rel.get(dest) if kind == 9 else None
        if dest == 0x64df4a0:
            if not (kind == 9 and sym.name == "_rjem_sdallocx" and target == 0x635de30):
                raise AssertionError()
        if dest == 0x63f0a50:
            if not (kind == 4 and sym.name == "_Unwind_Resume"):
                raise AssertionError()
        bindings.append((off, kind, hex(dest), hex(target) if target else "-"))
    return True, result + [stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"],
                            len(fields), bindings, frame, b.hex()]


def tuple_error(t, pair, objects):
    obj, fn = pair
    vt, = [s for x, k, s, add in fn[2] if (x, k, add) == (39, 2, -4)]
    j = vt["st_shndx"]
    if not (vt["st_value"] == 0 and obj.bytes(j) == t.read(0x646b350, 32)):
        raise AssertionError()
    if not (frames["rel"](t, TUPLE+39) == 0x646b350):
        raise AssertionError()
    (off, (kind, sym, add)), = obj.relocs[j].items()
    if not ((off, kind, add) == (24, 1, 0)):
        raise AssertionError()
    dest = t.rel[0x646b368]
    if not (dest == 0x38db600):
        raise AssertionError()
    key = symname(obj, sym)
    if not ("TupleVisitor" in key):
        raise AssertionError()
    child, = [p for p in objects[key] if p[0] is obj] or objects[key]
    ok, row = compare(t, dest, *child)
    if not (ok and row[3] == 25):
        raise AssertionError()
    if not (frames["rel"](t, dest+14) == 0x7a0390):
        raise AssertionError()
    if not (t.read(0x7a0390, 17) == b"a tuple of size 2"):
        raise AssertionError()
    if not (frames["rel"](t, TUPLE+95) == 0x44f07a):
        raise AssertionError()
    if not (t.read(0x44f07a, 30) == b"\x0einvalid type: \xc0\x0b, expected \xc0\x00"):
        raise AssertionError()
    return row


def error_path(t):
    # Only ordinary returns. Byte widened into ESI, result in rsp+152.
    caller = t.read(0x376b98d, 13)
    if not (caller.hex() == "410fb63424488dbc2498000000"):
        raise AssertionError()
    ret = t.read(0x380a1dd, 16)
    if not (ret.hex() == "48c703010000004889d84883c4505bc3"):
        raise AssertionError()
    test = t.read(0x376b9b8, 14)
    if not (test.hex() == "80bc2498000000000f85e2000000"):
        raise AssertionError()
    if not (frames["rel"](t, 0x376b9c2) == 0x376baa8):
        raise AssertionError()
    if not (t.read(0x376bacd, 7) == ret[:7]):
        raise AssertionError()
    print("tuple error", caller.hex(), ret.hex(), test.hex(), "0x376baa8")


def walk(t, folder):
    objects = defaultdict(list)
    for path in sorted((folder / "release/deps").glob("alt_evm_decode_bin-*.alt_evm_decode-*.rcgu.o.rcgu.o")):
        obj = state.Obj(path)
        for fn in obj.funcs:
            objects[fn[0]].append((obj, fn))
    root, = [p for n in objects if all(tag in n for tag in
             ("4Rows", "SeqDeserializer", "visit_seq", "TransactionSigned", "7Address"))
             for p in objects[n]]
    results = {}
    links = {}

    def follow(a, pair):
        obj, fn = pair
        record = compare(t, a, obj, fn)
        if a == TUPLE and record[0]:
            results[0x38db600] = True, tuple_error(t, pair, objects)
        if a == TX and record[0]:
            record[1].append(dispatch(t, pair))
        if a in results:
            if a == 0x4373f50:
                # Separate sort_by monomorphizations, one target. Compare
                # everything including bindings and frame except the name.
                old = results[a][1]
                if not (record[0] and record[1][:2] == old[:2] and record[1][3:] == old[3:]):
                    raise AssertionError()
                if not ("BTreeMap" in old[2] and "from_unique_rows" in record[1][2]):
                    raise AssertionError()
                old[2] = (old[2], record[1][2])
            else:
                if not (record == results[a]):
                    raise AssertionError()
            return
        results[a] = record
        if not record[0]:
            return
        for x, dest in EDGES.get(a, {}).items():
            s, = [s for off, k, s, add in fn[2] if (off, k, add) == (x, 4, -4)]
            if not (t.read(a+x-1, 1) == b"\xe8" and frames["rel"](t, a+x) == dest):
                raise AssertionError()
            key = symname(obj, s)
            local = [p for p in objects[key] if p[0] is obj]
            child, = local or objects[key]
            links[a+x-1] = dest
            follow(dest, child)

    follow(VISITOR, root)
    return results, links


def dispatch(t, pair):
    obj, fn = pair
    sym, = [s for x, k, s, add in fn[2] if x == 28 and k == 2]
    table = frames["rel"](t, TX+28)
    if not (table == 0x7bda20):
        raise AssertionError()
    j = sym["st_shndx"]
    if not (obj.bytes(j) == bytes(16) and set(obj.relocs[j]) == set(range(0, 16, 4))):
        raise AssertionError()
    raw = t.read(table, 16)
    for i in range(0, 16, 4):
        kind, label, add = obj.relocs[j][i]
        if not (kind == 2 and label["st_shndx"] == fn[3] and label["st_value"] == 0):
            raise AssertionError()
        target = TX+add-i
        if not (TX <= target < t.fde[TX]):
            raise AssertionError()
        if not (table + struct.unpack_from("<i", raw, i)[0] == target):
            raise AssertionError()
    return raw.hex()


def layout(t):
    # In the authorization branch, the fallthrough after testing capacity
    # loads the pointer, multiplies the saved capacity by 128 + 8 and frees.
    raw = t.read(AUTH+0x6e, 38)
    if not (raw[:34].hex() == ("488b83900000004885c0741a488bbb98000000"
                             "4889c148c1e107488d34c131d2ff15")):
        raise AssertionError()
    if not (frames["rel"](t, AUTH+0x90) == 0x64df4a0):
        raise AssertionError()
    print("authorization", hex(AUTH+0x6e), raw.hex())
    for n in [0, 1, 2, 255, (2**63-1)//136]:
        if not ((n << 7) + n*8 == 136*n):
            raise AssertionError()
        if not ((128*n == 136*n) == (n == 0)):
            raise AssertionError()


def main(paths):
    if not __debug__ or len(paths) != 9 or len(set(p.resolve() for p in paths)) != 9:
        raise ValueError("supply distinct split A/B, base, wire, nested, element, array, retain and both builds")
    t = state.Target()
    print("node115", state.SHA)
    layout(t)
    error_path(t)
    results, links = walk(t, paths[0])
    if not ((results, links) == walk(t, paths[1])):
        raise AssertionError()
    if not (len(links) == 45 and len(results) == 28):
        raise AssertionError()
    if not (all(ok for ok, row in results.values())):
        raise AssertionError()
    print("call sites", [(hex(x), hex(y)) for x, y in sorted(links.items())])
    print("qualified start end role object_size source_sha target_sha raw outside fields",
          "(offset, type, destination, RELATIVE) frame bytes [switch]")
    rows = []
    for a, (ok, row) in sorted(results.items()):
        print(ok, *row)
        if ok:
            rows.append(row)
    twins = defaultdict(list)
    for r in rows:
        twins[r[4]].append(r[0])
    print("object hashes", len(twins), "reused", [v for v in twins.values() if len(v) > 1])
    if not (all(r[6] < r[3] and r[7]+4*r[8] == r[3] for r in rows)):
        raise AssertionError()
    print("qualified functions bytes raw outside fields", len(rows),
          *(sum(r[i] for r in rows) for i in [3, 6, 7, 8]))
    for mode, path, misses in [
        ("base", paths[2], {COLLECT: 484, VECTOR: 413, ROW: 195}),
        ("wire", paths[3], {COLLECT: 484, AUTH: 175}),
        ("nested", paths[4], {COLLECT: 484, TX: 910}),
        ("element", paths[5], {COLLECT: 484}),
        ("array", paths[6], {COLLECT: 478}),
        ("retain", paths[7], {COLLECT: 487}),
        ("both", paths[8], {0x357f3a0: 2422}),
    ]:
        other, edges = walk(t, path)
        if not (all(links[x] == d for x, d in edges.items())):
            raise AssertionError()
        if not ({a: row[3] for a, (ok, row) in other.items() if not ok} == misses):
            raise AssertionError()
        print(mode, "calls", len(edges), "checked", len(other))
        for a, (ok, row) in sorted(other.items()):
            if ok:
                if not (row[4] == results[a][1][4]):
                    raise AssertionError()
            else:
                print("miss", *row)


if __name__ == "__main__":
    main([Path(p) for p in sys.argv[1:]])
