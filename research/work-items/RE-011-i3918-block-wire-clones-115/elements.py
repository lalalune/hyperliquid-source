"""RE-011 #3918. Resolve the two block vector clone call trees. MIT."""
import argparse
from collections import deque
import json
from pathlib import Path
import struct

import capstone
import prior
import verify as v

HERE = Path(__file__).resolve().parent
GOT = {
    **v.GOT,
    0x64df730: (0x1680e60, "5panic"),
    0x64df6b8: (0x1680e80, "9panic_fmt"),
    0x64df9f0: (0x5c87d50, "4Once4call"),
    0x64df830: (0x1680c10, "unwrap_failed"),
}
LOCATION = {0x642d4e8, 0x642dbb8, 0x642de88, 0x642d640, 0x642d658}
TABLE, VTABLE = 0x5e93b0, 0x642d500
DATA = LOCATION | {TABLE, VTABLE, 0x5ea9e8, 0x5eb26c}
TX, BLOCK = 0x22b38a0, 0x2384b20
A, D, F = 0x64df480, 0x64df4a0, 0x64df498
M, R, P = 0x64df508, 0x63f0a50, 0x64df4c0
ONCE, ACCESS = 0x22f38ea, 0x23229b0
PANIC = [0x5ea9e8, 0x642dbb8, 0x64df730]
FMT = [0x5eb26c, 0x642de88, 0x64df6b8]
EDGES = {
    0x2322710: (266, "Vec", [A, TX, M, F, 0x2303080, R, P]),
    0x2322f80: (262, "Vec", [A, 0x232a940, M, F, 0x2311f50, R, P]),
    0x232a940: (1317, "Header", [M, M]),
    TX: (620, "TransactionSigned", [TABLE, 0x2330df0, 0x2330450, 0x2330840,
         0x2331060, M, 0x2330b30, ONCE, *PANIC, 0x230fe00, R, *FMT, P, P]),
    0x2330df0: (621, "TxLegacyWire", [M, ONCE, *PANIC, R, *FMT, P, P]),
    0x2330450: (997, "SignedAuthorization", [ACCESS, A, M, M, ONCE, F, *PANIC,
         0x230fec0, *FMT, P, P, D, 0x2309730, R]),
    0x2330840: (751, "TxEip1559Wire", [ACCESS, M, ONCE, *PANIC, 0x230fce0,
         *FMT, P, P, 0x2309730, R]),
    0x2331060: (525, "TxEip4844Wire", [ACCESS, A, M, F, 0x2309730, R, D, 0x2309730, R]),
    0x2330b30: (703, "TxEip2930Wire", [ACCESS, M, ONCE, *PANIC, 0x230fd70,
         *FMT, P, P, 0x2309730, R]),
    ACCESS: (368, "Vec", [A, A, M, F, F, 0x23111e0, R]),
    ONCE: (73, "OnceLock", [VTABLE, 0x642d4e8, 0x64df9f0]),
    0x22f9540: (74, "vtable.shim", [0x642d640, 0x64df830, 0x642d658, 0x64df830]),
    0x22f35e0: (74, "call_once_force", [0x642d640, 0x64df830, 0x642d658, 0x64df830]),
    0x230fe00: (178, "TxEip4844Wire", [D, D, D]),
    0x230fec0: (182, "SignedAuthorization", [D, D, D]),
    0x230fce0: (144, "TxEip1559Wire", [D, D]),
    0x230fd70: (144, "TxEip2930Wire", [D, D]),
    0x2309730: (128, "AccessListItem", [D, D]),
    0x23111e0: (128, "AccessListItem", [D, D]),
    0x2303080: (194, "TransactionSigned", [0x23001a0, D, 0x23001a0, D, R, P]),
    0x2311f50: (208, "Header", [D, D, R, P]),
}


def imports(t, d, key):
    if d == R:
        assert key == "_Unwind_Resume" and t.read(d, 2) == bytes.fromhex("ff25")
        assert v.REL(t, d+2) == 0x64ee178 and v.SHARED["imported"](".rela.plt", 7, 0x64ee178, key)
    elif d == M:
        assert key == "memcpy" and v.SHARED["imported"](".rela.dyn", 6, d, key)
    else:
        dest, suffix = GOT[d]
        assert key.endswith(suffix) and t.rel[d] == dest and dest in t.fde


def data(t, o, sec, d, sym, links):
    j = sym["st_shndx"]
    raw = o.bytes(j)
    assert sym["st_value"] == 0
    got = t.read(d, len(raw))
    rec = dict(address=d, target=got.hex(), source=raw.hex())
    if d == TABLE:
        assert raw == bytes(20) and sorted(o.relocs[j]) == list(range(0, 20, 4))
        rec["arms"] = []
        for x, (k, ref, add) in sorted(o.relocs[j].items()):
            assert k == 2 and ref["st_shndx"] == sec and ref["st_value"] == 0
            to = TX + add - x
            assert d + struct.unpack_from("<i", got, x)[0] == to
            rec["arms"].append(dict(offset=x, addend=add, target=to))
        assert [a["target"] for a in rec["arms"]] == [
            0x22b38c9, 0x22b3a64, 0x22b38fa, 0x22b3917, 0x22b38dd]
    elif d == VTABLE:
        assert got == raw and len(raw) == 40 and sorted(o.relocs[j]) == [24, 32]
        rec["methods"] = []
        for x, addr in [(24, 0x22f9540), (32, 0x22f35e0)]:
            kind, ref, add = o.relocs[j][x]
            assert kind == 1 and add == 0 and t.rel[d+x] == addr
            rec["methods"].append(dict(slot=d+x, target=addr, symbol=v.SHARED["old"]["symbol_key"](o, ref)))
            links.append((addr, ref))
    elif d in LOCATION:
        assert got == raw and len(raw) == 24 and list(o.relocs[j]) == [0]
        kind, ref, add = o.relocs[j][0]
        assert kind == 1
        n, line, col = struct.unpack("<QII", raw[8:])
        start = ref["st_value"] + add
        path = o.bytes(ref["st_shndx"])[start:start+n]
        assert len(path) == n and path == t.read(t.rel[d], n)
        rec.update(path=path.decode(), path_va=t.rel[d], line=line, column=col)
    else:
        assert got == raw and len(raw) == {0x5ea9e8: 40, 0x5eb26c: 60}[d] and not o.relocs.get(j)
    return rec


def function(t, o, f, a):
    name, code, fields, sec, pos = f
    n, token, dest = EDGES[a]
    assert token in name and pos == 0 and code == o.bytes(sec)
    assert t.fde[a] == a+n and len(fields) == len(dest)
    target = t.read(a, n)
    diff, mask = v.SHARED["compare"](code, target, fields)
    bindings, rels, links, records = {}, [], [], []
    for (x, kind, sym, add), d in zip(fields, dest):
        key = v.SHARED["old"]["symbol_key"](o, sym)
        assert bindings.setdefault(d, key) == key and v.REL(t, a+x) == d
        assert kind == (2 if d in DATA else 9 if d in GOT or d == M else 4)
        if d in DATA:
            records.append(data(t, o, sec, d, sym, links))
        elif d in GOT or d in (R, M):
            imports(t, d, key)
        else:
            assert d in t.fde
            links.append((d, sym))
        rels.append(dict(offset=x, width=4, kind=kind, addend=add, target=d, object_symbol=key))
    assert len(set(bindings.values())) == len(bindings)
    signed, unequal = prior.check_body(target, code, a, rels)
    assert unequal == diff and [signed[r["offset"]][1] for r in rels] == dest
    report = dict(start=a, end=a+n, symbol=name, source_sha=v.sha(code), target_sha=v.sha(target),
                  target_hex=target.hex(), raw_unequal=diff, raw_equal=n-len(diff),
                  outside_fields=n-len(mask), relocations=rels,
                  unwind=v.frame(t, a, o, sec), data=records)
    return report, links


def controls(t, o, f, r):
    a, end = r["start"], r["end"]
    fields, code = r["relocations"], f[1]
    target = bytes.fromhex(r["target_hex"])
    for wrong in (code[:-1], code+b"\0", t.read(a+1, len(code)), bytes([code[0]^1])+code[1:]):
        v.expect_reject(prior.check_body, target, wrong, a, fields)
    for i in range(len(fields)):
        v.expect_reject(prior.check_body, target, code, a, fields[:i]+fields[i+1:])
    points = {a, end-1, r["unwind"]["fde"]+12, r["unwind"]["cie"]+9}
    if r["unwind"]["lsda"]:
        points.add(r["unwind"]["lsda"])
    points.update(a+x["offset"] for x in fields)
    for blob in r["data"]:
        points.add(blob["address"])
        if "path_va" in blob:
            points.add(blob["path_va"])
        for arm in blob.get("arms", []):
            points.add(TABLE+arm["offset"])
    read = t.read
    for pt in sorted(points):
        def damaged(start, n):
            buf = bytearray(read(start, n))
            if start <= pt < start+n:
                buf[pt-start] ^= 1
            return bytes(buf)
        try:
            t.read = damaged
            v.expect_reject(function, t, o, f, a)
        finally:
            t.read = read
    return len(points), len(fields)+4


def units(build, n):
    out = [v.ELF.Obj(p) for p in sorted((build/"elements"/f"u{n}").glob("clone.clone.*.o"))]
    assert len(out) == n
    return out


def start_nodes(t, objects, n):
    o, f = v.select(objects, "copy_block")
    _, root, fields, _, _ = f
    assert len(root) == (500 if n == 1 else 474)
    if n == 2:
        model = json.loads((HERE/"census.json").read_text())["records"][0]
        assert model["source_sha"] == v.sha(root)
        prior.check_body(t.read(BLOCK, 474), root, BLOCK, model["relocations"])
        assert [(r["offset"], r["kind"], r["addend"]) for r in model["relocations"]] == [
            (x, k, add) for x, k, s, add in fields]
    roots = [v.SHARED["old"]["fn_at"](objects, o, s) for _, _, s, _ in fields[:3]]
    assert [len(f[1]) for _, f in roots] == [1317 if n == 1 else 1320, 266, 262]
    for a, (obj, fn) in zip((0x2322710, 0x2322f80), roots[1:]):
        assert v.SHARED["compare"](fn[1], t.read(a, t.fde[a]-a), fn[2])
        assert [v.REL(t, a+x) for x, *_ in fn[2]] == EDGES[a][2]
    return roots, dict(units=n, root_hex=root.hex(), header_hex=roots[0][1][1].hex(),
                       tx_vector=v.sha(roots[1][1][1]), header_vector=v.sha(roots[2][1][1]))


def collect(t, build):
    objs = units(build, 1)
    roots, first = start_nodes(t, objs, 1)
    other, alternate = start_nodes(t, units(build, 2), 2)
    assert first["tx_vector"] == alternate["tx_vector"] and first["header_vector"] == alternate["header_vector"]
    queue = deque([(0x2322710, *roots[1]), (0x2322f80, *roots[2])])
    found, records, binary, failures = {}, [], b"", {}
    n_target = n_controls = 0
    while queue:
        a, o, f = queue.popleft()
        if a in found:
            assert found[a] == f[0]
            continue
        found[a] = f[0]
        if a == 0x23001a0:
            target = t.read(a, t.fde[a]-a)
            assert len(f[1]) == 748 and len(target) == 330
            failures[a] = dict(symbol=f[0], source=f[1].hex(), target=target.hex())
            continue
        row, links = function(t, o, f, a)
        for dest, sym in links:
            queue.append((dest, *v.SHARED["old"]["fn_at"](objs, o, sym)))
        row["source_offset"] = len(binary)
        binary += f[1]
        records.append(row)
        x, y = controls(t, o, f, row)
        n_target += x
        n_controls += y
        print(f'{a:#x} raw {row["raw_equal"]}/{len(f[1])} outside fields {row["outside_fields"]} '
              f'fields {len(row["relocations"])} LSDA {len(row["unwind"]["table"])//2}')
    assert set(found) == set(EDGES) | {0x23001a0}
    assert found[0x232a940] == roots[0][1][0]
    assert found[0x2309730] == found[0x23111e0]
    assert len(set(found.values())) == len(found)-1
    refs = [v.caller(t, BLOCK, site, d) for site, d in [
        (0x2384b96, 0x2322710), (0x2384ba7, 0x2322f80)]]
    print(len(records), "complete FDEs", len(binary), "bytes", sum(r["raw_equal"] for r in records), "raw",
          sum(r["outside_fields"] for r in records), "outside fields")
    print("rejected", n_target, "target mutations and", n_controls, "body and field mutations")
    print("negative one unit parent 500/474, two unit header 1320/1317, tx drop 748/330")
    return dict(target_sha256=v.ELF.SHA, got=GOT, callers=refs, units=[first, alternate],
                records=records, gaps=failures, target_controls=n_target, object_controls=n_controls), binary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("build", type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    assert v.ELF.SHA == prior.SHA
    t = v.ELF.Target()
    print("RE-011 #3918 #115", v.ELF.SHA)
    doc, body = collect(t, args.build)
    for path, raw in [("elements.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()),
                      ("element-bodies.bin", body)]:
        if args.write:
            (HERE/path).write_bytes(raw)
        assert (HERE/path).read_bytes() == raw
        print(path, v.sha(raw))


if __name__ == "__main__":
    main()
