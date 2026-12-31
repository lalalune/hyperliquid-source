"""RE-011 #3918 | Full pretty JSON header and 23 direct and delegated keys. MIT."""
import argparse
import json
from pathlib import Path
import runpy

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
outer = runpy.run_path(str(ROOT/"research/work-items/RE-011-evm-archive-json-5af7b60/census.py"))
elf, old, sha, rel, shared = (outer[k] for k in ("elf", "old", "sha", "rel", "shared"))
WINDOW_PREFIX = "node115-evm-archive-header-"
START = 0x5ae03e0
SITES = [(0x5087400, 0x50875af), (0x5b63d50, 0x5b63e58)]
ORDER = ("parentHash sha3Uncles miner stateRoot transactionsRoot receiptsRoot logsBloom "
         "difficulty number gasLimit gasUsed timestamp extraData mixHash nonce baseFeePerGas "
         "withdrawalsRoot blobGasUsed excessBlobGas parentBeaconBlockRoot requestsHash "
         "blockAccessListHash slotNumber").split()
DIRECT = {0x93e3a9, 0x93e3b3, 0x93e3bd, 0x93e3c2, 0x4557a0, 0x93e3cb, 0x93e3e0,
          0x93e400, 0x93e409, 0x93e41d, 0x93e444, 0x93e459, 0x93e465}
FIELDS = {0x5b67600, 0x5b67c70, 0x5b66790, 0x5b66e50, 0x5b66fe0,
          0x5b67280, 0x5b67980, 0x5b677a0, 0x5b67420, 0x5b66aa0}
ENTRY = {0x50788c0, 0x508fbc0, 0x506aac0, 0x509b360}
DIFFER = {0x510d230: "serialize_key", 0x4e2f650: "Hex", 0x4e2dcf0: "H160",
          0x5b56530: "end_object", 0x5963a10: "do_reserve_and_handle"}
CALLS = DIFFER | {d: "serialize_field" for d in FIELDS} | {d: "serialize_entry" for d in ENTRY}
CALLS.update({0x1680e60: "5panic", 0x5c54800: "6syntax", 0x1681da0: "panic_const_add_overflow"})


def build_delta(records, bodies_sha, census_sha):
    root = HERE.relative_to(ROOT).as_posix()
    src, ev = root + "/bodies.bin", root + "/census.json"
    r, = records
    w = dict(id=WINDOW_PREFIX+"5ae03e0", component="evm", dependency="vendored-crates",
             target="node115", label="Alloy Header pretty JSON writer, 23 keys (0x5ae03e0)",
             start=START, end=r["end"], target_body_sha256=r["target_sha"],
             source=dict(path=src, encoding="binary", offset=0, length=r["end"]-START,
                         body_sha256=r["source_body_sha256"]),
             source_kind="Rust 1.95.0 ThinLTO layout probe", evidence=ev,
             boundary_basis="Complete #115 FDE with CFI, two calls, equal STT_FUNC and 23 keys",
             relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={src: bodies_sha, ev: census_sha})


def load(path):
    objects = outer["load"](path)
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if "..Header$GT$9serialize" in f[0]]
    return objects, obj, fn


def inspect(t, objects, obj, fn):
    symbol, b, fields, sec, pos = fn
    assert pos == 0 and obj.bytes(sec) == b and len(b) == 1489
    assert t.starts.count(START) == 1 and t.fde[START] == START+len(b)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for parent, site in SITES:
        assert parent <= site <= t.fde[parent]-5
        edge = list(md.disasm(t.read(parent, site+5-parent), parent))[-1]
        assert edge.address == site and edge.mnemonic == "call" and edge.operands[0].imm == START
    raw = t.read(START, len(b))
    diff, mask = shared["compare"](b, raw, fields)
    frame = shared["frames"]["unwind"](t, START, obj, sec)
    assert frame["lsda"] is None
    ins = list(md.disasm(raw, START))
    assert sum(i.size for i in ins) == len(raw)
    ends = {i.address+i.size-START: i for i in ins}
    keys, data, rels, helpers, refs, slots = [], [], [], {}, {}, {}

    def key(o, s, d, owner, x):
        name = ORDER[len(keys)]
        expected = name.encode()
        src, (j, off, _) = old["resolve"](objects, o, s)
        actual = src.bytes(j)[off:off+len(expected)]
        if actual != expected or actual != t.read(d, len(expected)):
            raise ValueError(f"unexpected {name}: {actual!r}")
        keys.append(dict(name=name, address=d, owner=owner, offset=x, raw=actual.hex()))

    def helper(s, d):
        o, (sym, code, records, _, _) = old["fn_at"](objects, obj, s)
        assert CALLS[d] in sym
        target = t.read(d, t.fde[d]-d)
        h = dict(address=d, symbol=sym, candidate_length=len(code), target_length=len(target),
                 target_sha=sha(target), candidate_sha=sha(code))
        if d in DIFFER:
            assert len(code) != len(target)
            return h
        changes, _ = shared["compare"](code, target, records)
        h.update(raw_unequal=changes, fields=[dict(offset=x, kind=k, to=rel(t, d+x))
                                             for x, k, _, _ in records])
        if d in FIELDS:
            assert len(code) == 201
            x, kind, literal, add = records[0]
            assert (x, kind, add) == (23, 2, -4)
            key(o, literal, rel(t, d+x), d, x)
            for v, k, ref, _ in records[1:]:
                if k == 2:
                    data.append(outer["constant"](t, objects, o, ref, rel(t, d+v)))
        return h

    for x, k, s, add in fields:
        d = rel(t, START+x)
        i = ends[x+4]
        token = old["symbol_key"](obj, s)
        assert refs.setdefault(d, token) == token
        if k == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
        else:
            assert i.disp_size == 4 and "rip" in i.op_str and i.address+i.size+i.disp == d
            assert i.mnemonic == ("lea" if k == 2 else "call")
        if d in DIRECT:
            assert k == 2
            key(obj, s, d, START, x)
        elif k == 2:
            data.append(outer["constant"](t, objects, obj, s, d))
        else:
            if k == 9:
                slots[d] = outer["GOT"][d]
                assert t.rel[d] == slots[d]
            dst = slots.get(d, d)
            if dst not in helpers:
                helpers[dst] = helper(s, dst)
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=token))
    assert len(fields) == 52 and len(refs) == len(set(refs.values()))
    assert set(helpers) == set(CALLS) and [r["name"] for r in keys] == ORDER
    assert {r["address"] for r in keys if r["owner"] == START} == DIRECT
    assert {r["address"] for r in data} == {0x91c251, 0x64bcba8, 0x64a1eb8}
    matches = shared["frames"]["matches"]
    for bad in (b[:-1], b+b"\0", t.read(START+1, len(b))):
        assert not matches(bad, raw, rels)
    for r in rels:
        assert not matches(b, raw, [other for other in rels if other != r])
    for x in set(range(len(b)))-mask:
        assert not matches(b, raw[:x]+bytes([raw[x]^1])+raw[x+1:], rels)
    print(f"{START:#x} raw={len(b)-len(diff)}/{len(b)} fields={len(fields)} outside={len(b)-len(mask)} unequal=0")
    return dict(start=START, end=START+len(b), source_offset=0, symbol=symbol, callers=SITES,
                target_hex=raw.hex(), target_sha=sha(raw), source_body_sha256=sha(b), raw_unequal=diff,
                relocations=rels, helpers=list(helpers.values()), keys=keys, data=data, got=slots, unwind=frame)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("renamed", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    print("node115", elf.SHA)
    normal, wrong = load(args.build), load(args.renamed)
    row = inspect(t, *normal)
    body = normal[2][1]
    assert body == wrong[2][1]
    try:
        inspect(t, *wrong)
    except ValueError as exc:
        assert str(exc) == "unexpected slotNumber: b'slotNumbeX'"
        print("reject unchanged header code", exc)
    else:
        raise AssertionError("accepted changed delegated key")
    for r in row["keys"]:
        print(hex(r["owner"]), hex(r["address"]), r["name"])
    for h in row["helpers"]:
        print(hex(h["address"]), h["candidate_length"], h["target_length"],
              "equal outside fields" if "raw_unequal" in h else "extent mismatch")
    report = (json.dumps(dict(target_sha256=elf.SHA, records=[row]), indent=2, sort_keys=True)+"\n").encode()
    for file, content in [("bodies.bin", body), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS shifted, short, long, every field omission and every unmasked byte flip")
