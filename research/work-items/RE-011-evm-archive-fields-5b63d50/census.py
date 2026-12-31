"""RE-011 #3918. Node 115 pretty header and body writers. MIT."""
import argparse
import json
from pathlib import Path
import runpy

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-011-evm-archive-json-5af7b60"
outer = runpy.run_path(str(BASE / "census.py"))
elf, old, sha, rel, shared = (outer[k] for k in ("elf", "old", "sha", "rel", "shared"))
WINDOW_PREFIX = "node115-evm-archive-fields-"
PARENT = 0x5af7b60
HEADER, BODY = 0x5b63d50, 0x5b5f2d0
PLAN = {
    HEADER: ("SealedHeader", 467, 0x5af7d6b, 15, {0x459eb4: b"hash", 0x93ede9: b"header"}),
    BODY: ("BlockBody", 316, 0x5af7de4, 11, {0x93e717: b"transactions", 0x93ede3: b"ommers",
                                         0x93e723: b"withdrawals"}),
}
COMMON = {0x5b56530: "end_object", 0x5963a10: "do_reserve_and_handle", 0x1681da0: "panic_const_add_overflow"}
CALLS = {
    HEADER: COMMON | {0x510d230: "serialize_key", 0x4e2f650: "BlockHash", 0x5ae03e0: "Header", 0x1680e60: "5panic"},
    BODY: COMMON | {0x5097b40: "serialize_entry", 0x5087400: "serialize_entry",
                    0x507f2b0: "serialize_entry", 0x5c54800: "6syntax"},
}


def build_delta(records, bodies_sha, census_sha):
    root = HERE.relative_to(ROOT).as_posix()
    src, ev = root + "/bodies.bin", root + "/census.json"
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", component="evm", target="node115",
            label=f"EVM {r['name']} wire pretty JSON ({a:#x})",
            start=a, end=r["end"], target_body_sha256=r["target_sha"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["end"]-a, body_sha256=r["source_body_sha256"]),
            source_kind="Rust 1.95.0 ThinLTO reconstruction", evidence=ev,
            boundary_basis="Full #115 FDE and CFI, direct edge from 0x5af7b60 and equal STT_FUNC extent",
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def helper(t, objects, o, s, dst, token):
    _, (sym, b, fields, _, _) = old["fn_at"](objects, o, s)
    assert token in sym
    raw = t.read(dst, t.fde[dst]-dst)
    h = dict(address=dst, symbol=sym, target_length=len(raw), candidate_length=len(b),
             target_sha=sha(raw), candidate_sha=sha(b))
    if dst in (0x1681da0, 0x1680e60, 0x5c54800):
        diff, _ = shared["compare"](b, raw, fields)
        h.update(raw_unequal=diff, fields=[x for x, *_ in fields])
    else:
        assert len(raw) != len(b)
    return h


def select(objects, a):
    name, n, *_ = PLAN[a]
    (o, f), = [(o, f) for o in objects for f in o.funcs
               if f"rethp..{name}$u20$as" in f[0] and "$GT$9serialize" in f[0]]
    assert len(f[1]) == n and not f[4] and o.bytes(f[3]) == f[1]
    return o, f


def inspect(t, objects, a, offset):
    name, n, site, count, keys = PLAN[a]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    parent = json.loads((BASE/"census.json").read_bytes())["records"][0]
    assert parent["start"] == PARENT and PARENT <= site < parent["end"]-4
    assert t.read(PARENT, t.fde[PARENT]-PARENT).hex() == parent["target_hex"]
    edge, = [r for r in parent["relocations"] if r["offset"] == site+1-PARENT]
    assert edge["target"] == a and name in edge["object_symbol"]
    ins = list(md.disasm(t.read(PARENT, site+5-PARENT), PARENT))
    assert ins[-1].address == site and ins[-1].mnemonic == "call" and ins[-1].operands[0].imm == a
    o, (sym, b, fields, sec, _) = select(objects, a)
    assert t.starts.count(a) == 1 and t.fde[a] == a+n and t.read(a+n, 1) == b"\xcc"
    raw = t.read(a, n)
    diff, mask = shared["compare"](b, raw, fields)
    frame = shared["frames"]["unwind"](t, a, o, sec)
    assert frame["lsda"] is None
    ins = list(md.disasm(raw, a))
    assert sum(i.size for i in ins) == n
    ends = {i.address+i.size-a: i for i in ins}
    refs, rels, helpers, data, got = {}, [], {}, [], {}
    for x, k, s, add in fields:
        d = rel(t, a+x)
        i = ends[x+4]
        if k == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
        else:
            assert "rip" in i.op_str and i.disp_size == 4 and i.address+i.size+i.disp == d
            assert i.mnemonic == ("call" if k == 9 else "lea")
        key = old["symbol_key"](o, s)
        assert refs.setdefault(d, key) == key
        if k == 2:
            if d in keys:
                obj, (j, p, _) = old["resolve"](objects, o, s)
                literal = obj.bytes(j)[p:p+len(keys[d])]
                if literal != keys[d] or literal != t.read(d, len(literal)):
                    raise ValueError(f"wrong key at {d:#x}: {literal!r}")
                data.append(dict(address=d, raw=literal.hex()))
            else:
                data.append(outer["constant"](t, objects, o, s, d))
        else:
            if k == 9:
                got[d] = outer["GOT"][d]
                assert t.rel[d] == got[d]
            dst = got.get(d, d)
            if dst not in helpers:
                helpers[dst] = helper(t, objects, o, s, dst, CALLS[a][dst])
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=key))
    assert len(refs) == len(set(refs.values())) and set(helpers) == set(CALLS[a])
    assert [r["address"] for r in data] == list(keys)+([0x91c251, 0x64a1eb8] if a == HEADER else [])+[0x64bcba8]
    assert len(rels) == count
    match = shared["frames"]["matches"]
    for bad in (b[:-1], b+b"\0", t.read(a+1, n)):
        assert not match(bad, raw, rels)
    for r in rels:
        assert not match(b, raw, [x for x in rels if x != r])
    for x in set(range(n))-mask:
        assert not match(b, raw[:x]+bytes([raw[x]^1])+raw[x+1:], rels)
    print(f'{a:#x} {name} raw={n-len(diff)}/{n} fields={count} outside={n-len(mask)} unequal=0 FDE={frame["fde"]}')
    return b, dict(start=a, end=a+n, source_offset=offset, name=name, symbol=sym, parent=edge,
                   source_body_sha256=sha(b), target_hex=raw.hex(), target_sha=sha(raw),
                   raw_unequal=diff, relocations=rels, helpers=list(helpers.values()),
                   data=data, got=got, unwind=frame)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("renamed", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = elf.Target()
    print("node115", elf.SHA)
    normal, wrong = outer["load"](args.build), outer["load"](args.renamed)
    bodies, rows, seen = bytearray(), [], {}
    for address, error in [(HEADER, "wrong key at 0x459eb4: b'Hash'"), (BODY, "wrong key at 0x93ede3: b'uncles'")]:
        body, row = inspect(target, normal, address, len(bodies))
        assert select(wrong, address)[1][1] == body
        try:
            inspect(target, wrong, address, len(bodies))
        except ValueError as e:
            assert str(e) == error
            print("reject unchanged code", e)
        else:
            raise AssertionError("accepted renamed key")
        for h in row["helpers"]:
            assert seen.setdefault(h["address"], h) == h
        rows.append(row)
        bodies.extend(body)
    for dst, h in sorted(seen.items()):
        print(hex(dst), h["candidate_length"], h["target_length"],
              "equal outside fields" if "raw_unequal" in h else "extent mismatch")
    report = (json.dumps(dict(target_sha256=elf.SHA, records=rows), indent=2, sort_keys=True)+"\n").encode()
    for file, content in [("bodies.bin", bodies), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted extent, all field omissions and all unmasked byte flips")
