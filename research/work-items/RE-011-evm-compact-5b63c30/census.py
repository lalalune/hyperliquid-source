"""RE-011 #3918. Four compact JSON serializers, Linux x86-64 #115. MIT."""
import argparse
import json
from pathlib import Path
import runpy

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
pretty = runpy.run_path(str(HERE.parent / "RE-011-evm-archive-header-5ae03e0/census.py"))
outer, elf, old, shared, sha, rel = (pretty[k] for k in ("outer", "elf", "old", "shared", "sha", "rel"))
WINDOW_PREFIX = "node115-evm-compact-block-"
SEALED, BODY, TX, HEADER = 0x5b63c30, 0x5b5f190, 0x5b64260, 0x5ae09c0
# Order in .text. Each list includes both data and branch operands.
SYNTAX, RESERVE = 0x64e0b08, 0x5963a10
TAIL = [SYNTAX, RESERVE, RESERVE]
HASH, OPT = 0x50775f0, 0x5070d20
FIELDS = {0x5b67d80: 0x509b720, 0x5b66a60: 0x506b3e0, 0x5b669e0: 0x506b3e0,
          0x5b66a20: 0x506b3e0, 0x5b66d00: 0x506b3e0, 0x5b66310: 0x5075c30,
          0x5b66bb0: 0x507add0, 0x5b67a90: 0x507add0, 0x5b66350: 0x507add0,
          0x5b67200: 0x507add0}
PLAN = {
    SEALED: ("SealedHeader", 278, ["hash", "header"], "Hash",
             [0x459eb4, HASH, 0x93ede9, 0x5093410] + TAIL),
    BODY: ("BlockBody", 320, ["transactions", "ommers", "withdrawals"], "uncles",
           [0x93e717, 0x5070650, 0x93ede3, 0x5081f20, 0x93e723, 0x5085130] + TAIL),
    TX: ("TransactionSigned", 278, ["signature", "transaction"], "signaturX",
         [0x93eaad, 0x508f730, 0x93eab6, 0x506a2b0] + TAIL),
    HEADER: ("Header", 1110, pretty["ORDER"], "slotNumbeX",
             [0x93e3a9, HASH, 0x93e3b3, HASH, 0x93e3bd, 0x5091f70, 0x93e3c2, HASH,
              0x4557a0, HASH, 0x93e3cb, HASH, 0x5b67d80, 0x93e3e0, 0x507dfb0,
              0x5b66a60, 0x5b669e0, 0x5b66a20, 0x5b66d00, 0x93e400, 0x507a4c0,
              0x93e409, HASH, 0x5b66310, 0x5b66bb0, 0x93e41d, OPT, 0x5b67a90,
              0x5b66350, 0x93e444, OPT, 0x93e459, OPT, 0x93e465, OPT, 0x5b67200,
              0x5b67e00, SYNTAX, RESERVE]),
}
SITES = [
    (0x5af7fd0, 0x5af80bf, "call", 0x509ad90), (0x509ad90, 0x509ae4a, "jmp", SEALED),
    (0x5af7fd0, 0x5af8113, "call", 0x509b080), (0x509b080, 0x509b13a, "jmp", BODY),
    (HEADER, 0x5ae0c07, "call", 0x507a4c0),
    (SEALED, 0x5b63ca1, "call", 0x5093410), (0x5093410, 0x50934ca, "jmp", HEADER),
    (BODY, 0x5b5f1d8, "call", 0x5070650), (0x5070650, 0x507072c, "call", TX),
    (0x5070650, 0x5070776, "call", TX), (BODY, 0x5b5f202, "call", 0x5081f20),
    (0x5081f20, 0x5081ffc, "call", HEADER), (0x5081f20, 0x5082046, "call", HEADER),
]


def build_delta(records, bodies_sha, census_sha):
    root = HERE.relative_to(ROOT).as_posix()
    src, ev = root + "/bodies.bin", root + "/census.json"
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        w = dict(id=WINDOW_PREFIX + f"{a:x}", component="evm", target="node115",
                 label=f"EVM {r['name']} compact JSON ({a:#x})",
                 start=a, end=r["end"], target_body_sha256=r["target_sha"],
                 source=dict(path=src, encoding="binary", offset=r["source_offset"],
                             length=r["end"]-a, body_sha256=r["source_body_sha256"]),
                 source_kind="Rust 1.95.0 ThinLTO wire reconstruction", evidence=ev,
                 boundary_basis="Complete #115 FDE, CFI, archive writer edges and equal STT_FUNC",
                 relocations=dict(path=ev, pointer=["records", i, "relocations"]))
        if a == HEADER:
            w.update(dependency="vendored-crates", label="Alloy Header compact JSON (0x5ae09c0)")
        if a in ENTRIES:
            w.update(dependency="vendored-crates", label=f"serde JSON {r['name']} entry ({a:#x})")
        windows.append(w)
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def callers(t, md):
    result = []
    for start, pc, op, dest in SITES:
        assert start <= pc <= t.fde[start]-5 and dest in t.fde
        b = t.read(start, pc+5-start)
        i = list(md.disasm(b, start))[-1]
        assert (i.address, i.size, i.mnemonic, i.imm_size, i.operands[0].imm) == (pc, 5, op, 4, dest)
        result.append(dict(start=start, pc=pc, instruction=op, raw=b[-5:].hex(), target=dest))
    for pc, stride in [(0x5070741, 304), (0x5082012, 768)]:
        i = next(md.disasm(t.read(pc, 8), pc))
        assert i.mnemonic == "add" and i.op_str == f"r14, {stride:#x}"
    return result


def select(objects, start):
    name, size, *_ = PLAN[start]
    (o, fn), = [(o, f) for o in objects for f in o.funcs if f"..{name}$" in f[0]
                and "$GT$9serialize" in f[0] and len(f[1]) == size]
    assert not fn[4] and o.bytes(fn[3]) == fn[1]
    return o, fn


def controls(b, raw, rels, mask, shifted):
    matches = shared["frames"]["matches"]
    for bad in (b[:-1], b+b"\0", shifted):
        assert not matches(bad, raw, rels)
    for r in rels:
        assert not matches(b, raw, [other for other in rels if other != r])
    for x in set(range(len(b)))-mask:
        assert not matches(b, raw[:x]+bytes([raw[x]^1])+raw[x+1:], rels)


def inspect(t, md, objects, start, offset):
    name, size, order, _, expected = PLAN[start]
    obj, (symbol, b, fields, sec, _) = select(objects, start)
    assert t.starts.count(start) == 1 and t.fde[start] == start+size
    raw = t.read(start, size)
    diff, mask = shared["compare"](b, raw, fields)
    frame = shared["frames"]["unwind"](t, start, obj, sec)
    assert frame["lsda"] is None
    ins = list(md.disasm(raw, start))
    assert sum(i.size for i in ins) == size
    ends = {i.address+i.size-start: i for i in ins}
    keys, rels, helpers, refs = [], [], {}, {}

    def key(o, s, d, owner, x):
        expected_key = order[len(keys)].encode()
        src, (j, off, _) = old["resolve"](objects, o, s)
        value = src.bytes(j)[off:off+len(expected_key)]
        assert t.read(d, len(expected_key)) == expected_key
        if value != expected_key:
            raise ValueError(value.decode())
        keys.append(dict(name=value.decode(), address=d, owner=owner, offset=x, raw=value.hex()))

    def helper(s, d):
        o, (sym, code, records, _, _) = old["fn_at"](objects, obj, s)
        tag = {RESERVE: "do_reserve_and_handle", 0x5c54800: "6syntax", 0x5b67e00: "3end"}.get(d)
        assert (tag or ("serialize_field" if d in FIELDS else "serialize_entry")) in sym
        target = t.read(d, t.fde[d]-d)
        h = dict(address=d, symbol=sym, candidate_length=len(code), target_length=len(target),
                 target_sha=sha(target), candidate_sha=sha(code))
        if d not in FIELDS and d not in (0x5b67e00, 0x5c54800):
            assert len(code) != len(target)
            return h
        changes, _ = shared["compare"](code, target, records)
        h.update(raw_unequal=changes, fields=[dict(offset=x, kind=k, to=rel(t, d+x))
                                             for x, k, _, _ in records])
        if d in FIELDS:
            assert [(x,k) for x,k,_,_ in records] == [(11,2), (21,4), (46,9)]
            assert rel(t, d+21) == FIELDS[d] and rel(t, d+46) == SYNTAX
            key(o, records[0][2], rel(t, d+11), d, 11)
        return h

    for (x, k, s, add), d in zip(fields, expected, strict=True):
        assert rel(t, start+x) == d
        i = ends[x+4]
        token = old["symbol_key"](obj, s)
        assert refs.setdefault(d, token) == token
        if k == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
        else:
            assert i.disp_size == 4 and "rip" in i.op_str and i.address+i.size+i.disp == d
            assert i.mnemonic == ("lea" if k == 2 else "call")
        if k == 2:
            key(obj, s, d, start, x)
        else:
            if k == 9:
                assert d == SYNTAX and t.rel[d] == 0x5c54800
            dst = t.rel[d] if k == 9 else d
            if dst not in helpers:
                helpers[dst] = helper(s, dst)
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=token))
    assert len(refs) == len(set(refs.values())) and [r["name"] for r in keys] == order
    controls(b, raw, rels, mask, t.read(start+1, size))
    print(f"{start:#x} {name} raw={size-len(diff)}/{size} fields={len(fields)} outside={size-len(mask)} unequal=0")
    return b, dict(start=start, end=start+size, source_offset=offset, symbol=symbol, name=name,
                   target_hex=raw.hex(), target_sha=sha(raw), source_body_sha256=sha(b), raw_unequal=diff,
                   relocations=rels, helpers=list(helpers.values()), keys=keys, got={SYNTAX: t.rel[SYNTAX]},
                   unwind=frame)


# Separate instantiation. The enclosing record writers change length here.
ENTRIES = {
    0x5070650: ("transactions", BODY, 326, 1, 654, TX, "TransactionSigned", 2, 6),
    0x507a4c0: ("extraData", HEADER, 1113, 20, 392, 0x50b46e0, "prefixed", 1, 4),
}


def entry(t, md, objects, address, offset):
    label, parent, parent_size, index, size, element, token, count, reserves = ENTRIES[address]
    (owner, caller), = [(o, f) for o in objects for f in o.funcs
                        if f"..{PLAN[parent][0]}$" in f[0] and "$GT$9serialize" in f[0]
                        and len(f[1]) == parent_size]
    assert PLAN[parent][4][index] == address
    # Resolve the key before following the next call. The caller is uncredited.
    _, kind, key, add = caller[2][index-1]
    assert (kind, add) == (2, -4)
    data, (j, off, _) = old["resolve"](objects, owner, key)
    assert data.bytes(j)[off:off+len(label)] == label.encode()
    _, kind, s, add = caller[2][index]
    assert (kind, add) == (4, -4)
    obj, (symbol, b, fields, sec, pos) = old["fn_at"](objects, owner, s)
    assert "serialize_entry" in symbol and pos == 0 and obj.bytes(sec) == b
    assert t.starts.count(address) == 1 and t.fde[address] == address+size and len(b) == size
    raw = t.read(address, size)
    diff, mask = shared["compare"](b, raw, fields)
    frame = shared["frames"]["unwind"](t, address, obj, sec)
    assert frame["lsda"] is None
    ins = list(md.disasm(raw, address))
    assert sum(i.size for i in ins) == size
    ends = {i.address+i.size-address: i for i in ins}
    expected = ([0x50a3510] + [element]*count + [RESERVE]*(count-1)
                + [0x91c251, 0x64a1ea0, 0x64df730] + [RESERVE]*reserves)
    refs, rels, literals, helpers = {}, [], [], {}
    for (x, k, s, add), d in zip(fields, expected, strict=True):
        assert rel(t, address+x) == d
        i = ends[x+4]
        name = old["symbol_key"](obj, s)
        assert refs.setdefault(d, name) == name
        if k == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
        else:
            assert i.disp_size == 4 and "rip" in i.op_str and i.address+i.size+i.disp == d
            assert i.mnemonic == ("lea" if k == 2 else "call")
        if k == 2:
            literals.append(outer["constant"](t, objects, obj, s, d))
        else:
            if k == 9:
                assert d == 0x64df730 and t.rel[d] == 0x1680e60
            dst = t.rel[d] if k == 9 else d
            if dst not in helpers:
                tag = {element: token, RESERVE: "do_reserve_and_handle",
                       0x50a3510: "format_escaped_str_contents", 0x1680e60: "5panic"}[dst]
                _, (sym, code, records, _, _) = old["fn_at"](objects, obj, s)
                assert tag in sym
                native = t.read(dst, t.fde[dst]-dst)
                h = dict(address=dst, symbol=sym, candidate_length=len(code), target_length=len(native),
                         target_sha=sha(native), candidate_sha=sha(code))
                if dst in (0x50a3510, 0x1680e60):
                    h["raw_unequal"] = shared["compare"](code, native, records)[0]
                    h["fields"] = [v for v, *_ in records]
                else:
                    assert len(code) != len(native)
                helpers[dst] = h
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=name))
    assert len(refs) == len(set(refs.values()))
    controls(b, raw, rels, mask, t.read(address+1, size))
    print(f"{address:#x} {label} raw={size-len(diff)}/{size} fields={len(fields)} outside={size-len(mask)} unequal=0")
    return b, dict(start=address, end=address+size, source_offset=offset, symbol=symbol, name=label,
                   target_hex=raw.hex(), target_sha=sha(raw), source_body_sha256=sha(b), raw_unequal=diff,
                   relocations=rels, helpers=list(helpers.values()), data=literals, got={0x64df730: 0x1680e60},
                   candidate_caller=caller[0], candidate_caller_length=parent_size, unwind=frame)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("renamed", type=Path)
    parser.add_argument("vec", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    print("node115", elf.SHA)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    edges = callers(t, md)
    normal, wrong = outer["load"](args.build), outer["load"](args.renamed)
    bodies, rows, seen = bytearray(), [], {}
    for address in PLAN:
        body, row = inspect(t, md, normal, address, len(bodies))
        assert select(wrong, address)[1][1] == body
        try:
            inspect(t, md, wrong, address, len(bodies))
        except ValueError as e:
            assert str(e) == PLAN[address][3]
            print("reject unchanged code with key", e)
        else:
            raise AssertionError("accepted renamed key")
        for h in row["helpers"]:
            assert seen.setdefault(h["address"], h) == h
        rows.append(row)
        bodies.extend(body)
    assert len(set(h["symbol"] for h in seen.values())) == len(seen)
    for dst, h in sorted(seen.items()):
        print(hex(dst), h["candidate_length"], h["target_length"],
              "equal outside fields" if "raw_unequal" in h else "extent mismatch")
    vec = outer["load"](args.vec)
    outer["LOCATIONS"].add(0x64a1ea0)
    for address in ENTRIES:
        body, row = entry(t, md, vec, address, len(bodies))
        rows.append(row)
        bodies.extend(body)
    report = (json.dumps(dict(target_sha256=elf.SHA, callers=edges, records=rows), indent=2, sort_keys=True)+"\n").encode()
    for file, content in [("bodies.bin", bodies), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted extent, all field omissions and all unmasked byte flips")
