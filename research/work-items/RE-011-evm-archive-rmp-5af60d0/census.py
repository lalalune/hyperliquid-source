"""RE-011 #3918. Archive block writer, node 115. MIT."""
import argparse
import json
from pathlib import Path
import runpy

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
shared = runpy.run_path(str(ROOT / "research/work-items/RE-011-evm-pretty-4212780/census.py"))
elf, sha, rel = shared["elf"], shared["sha"], shared["rel"]
WINDOW_PREFIX = "node115-evm-archive-rmp-"
START, MAP = 0x5af60d0, 0x4daa4e0
KEYS = {0x93ea3b: b"block", 0x459188: b"receipts", 0x93ea40: b"system_txs",
        0x93ea4a: b"read_precompile_calls", 0x93ea5f: b"highest_precompile_address"}
CALLS = {0x57ce100: "write_map_len", 0x57ceba0: "write_array_len", 0x57cf860: "write_str",
         0x5af7a60: "EvmBlock", 0x52d95a0: "Receipt", 0x527d2d0: "SystemTx",
         MAP: "L1Map", 0x4e2e850: "FixedBytes", 0x52f0080: "serialize_none"}
XREFS = [(0x5828a30, 0x5828c54, START), (0x5828a30, 0x5828d26, START),
         (START, 0x5af6242, MAP), (MAP, 0x4daa5ad, 0x527d660)]


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    source, ev = base + "/bodies.bin", base + "/census.json"
    r, = records
    assert r["start"] == START
    w = dict(id=WINDOW_PREFIX + "5af60d0", target="node115", component="evm",
             label="EVM BlockAndReceipts MessagePack via nested L1Map (0x5af60d0)",
             start=START, end=r["end"], target_body_sha256=r["target_sha"],
             source=dict(path=source, encoding="binary", offset=0, length=r["end"]-START,
                         body_sha256=r["source_body_sha256"]),
             source_kind="Rust 1.95.0 ThinLTO reconstruction",
             evidence=ev, boundary_basis="Complete #115 FDE, calls at 0x5828c54 and 0x5828d26, equal STT_FUNC and CFI",
             relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={source: bodies_sha, ev: census_sha})


def load(path):
    objects = [elf.Obj(p) for p in sorted(path.glob("evm_ser.*.o"))
               if p.read_bytes().startswith(b"\x7fELF")]
    (o, f), = [(o, f) for o in objects for f in o.funcs
               if "16BlockAndReceipts" in f[0] and "9serialize" in f[0]
               and "14FallibleWriter" in f[0] and f[0].startswith("_RINvXNvNtNt")]
    return objects, o, f


def check(t, objects, o, f):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for owner, site, dest in XREFS:
        assert owner <= site <= t.fde[owner]-5
        ins = list(md.disasm(t.read(owner, site+5-owner), owner))
        assert ins[-1].address == site and ins[-1].bytes[0] == 0xe8 and rel(t, site+1) == dest
    sym, b, fields, sec, pos = f
    assert pos == 0 and b == o.bytes(sec) and len(b) == 533 and t.fde[START] == 0x5af62e5
    raw = t.read(START, len(b))
    diff, mask = shared["compare"](b, raw, fields)
    frame = shared["frames"]["unwind"](t, START, o, sec)
    assert frame["lsda"] is None
    rels, names, keys, helpers = [], {}, [], {}

    def helper(obj, symbol, dst, token):
        owner, fn = shared["old"]["fn_at"](objects, obj, symbol)
        assert token in fn[0] and "FallibleWriter" in fn[0]
        n = t.fde[dst]-dst
        candidate, target = fn[1], t.read(dst, n)
        row = dict(address=dst, symbol=fn[0], target_length=n, target_sha=sha(target),
                   candidate_length=len(candidate), candidate_sha=sha(candidate))
        if dst in (MAP, 0x4e2e850, 0x52f0080):
            changes, _ = shared["compare"](candidate, target, fn[2])
            row.update(raw_unequal=changes, object_hex=candidate.hex(),
                       relocations=[dict(offset=x, kind=k, addend=add, width=4, target=rel(t, dst+x))
                                    for x, k, _, add in fn[2]])
        else:
            assert len(candidate) != n
        helpers[dst] = row
        if dst == MAP:
            assert "ReadPrecompileInput" in fn[0] and "ReadPrecompileResult" in fn[0]
            assert t.fde[dst] == 0x4daa5bb
            row["unwind"] = shared["frames"]["unwind"](t, dst, owner, fn[3])
            (x, k, sub, add), = fn[2]
            assert (x, k, add, rel(t, dst+x)) == (206, 4, -4, 0x527d660)
            helper(owner, sub, 0x527d660, "collect_seq")

    for x, k, s, add in fields:
        d = rel(t, START+x)
        name = shared["old"]["symbol_key"](o, s)
        assert names.setdefault(d, name) == name
        if k == 2:
            assert d in KEYS
            obj, (i, off, _) = shared["old"]["resolve"](objects, o, s)
            data = obj.bytes(i)[off:off+len(KEYS[d])]
            if data != KEYS[d] or data != t.read(d, len(data)):
                raise ValueError(f"key mismatch {d:#x}")
            keys.append(dict(address=d, offset=off, raw=data.hex()))
        else:
            assert k == 4 and d in CALLS
            if d not in helpers:
                helper(o, s, d, CALLS[d])
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=name))
    assert set(names) == set(CALLS) | set(KEYS) and len(set(names.values())) == len(names)
    assert [row["address"] for row in keys] == list(KEYS)
    assert len(rels) == 18
    for bad in [b[:-1], b+b"\0", bytes([b[0]^1])+b[1:], t.read(START+1, len(b))]:
        assert not shared["frames"]["matches"](bad, raw, rels)
    for r in rels:
        assert not shared["frames"]["matches"](b, raw, [x for x in rels if x != r])
    return dict(start=START, end=START+len(b), source_offset=0, symbol=sym, target_hex=raw.hex(),
                target_sha=sha(raw), source_body_sha256=sha(b), raw_unequal=diff,
                unmasked_equal=len(b)-len(mask), relocations=rels, data=keys,
                helpers=list(helpers.values()), unwind=frame)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    good = load(args.build / "normal")
    b = good[2][1]
    r = check(t, *good)
    print("target", elf.SHA)
    print(hex(START), "raw", len(b)-len(r["raw_unequal"]), "/", len(b),
          "outside RELA", r["unmasked_equal"], "keys", len(r["data"]), "CFI OK")
    for h in r["helpers"]:
        print(hex(h["address"]), h["candidate_length"], h["target_length"],
              "match modulo RELA" if "raw_unequal" in h else "extent mismatch")
    control = load(args.build / "control")
    assert b == control[2][1]
    try:
        check(t, *control)
    except ValueError as exc:
        assert str(exc) == "key mismatch 0x93ea4a"
        print("unchanged text rejected", exc)
    else:
        raise AssertionError("accepted renamed field")
    original = t.read
    points = {START, START+532, MAP, 0x4e2e850, 0x52f0080, int(r["unwind"]["fde"], 16)+12}
    points.update(KEYS)
    points.update(site+1 for _, site, _ in XREFS)
    points.update(START+x["offset"] for x in r["relocations"])
    for va in sorted(points):
        def corrupt(at, size):
            raw = bytearray(original(at, size))
            if at <= va < at+size:
                raw[va-at] ^= 1
            return bytes(raw)
        t.read = corrupt
        try:
            check(t, *good)
        except (AssertionError, ValueError):
            pass
        else:
            raise AssertionError(hex(va))
        finally:
            t.read = original
    print(len(points), "target mutations rejected, plus extent, shift, opcode and every mask omission")
    doc = dict(target_sha256=elf.SHA, callers=XREFS, records=[r])
    for name, data in [("bodies.bin", b), ("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
        print(name, sha(data))


if __name__ == "__main__":
    main()
