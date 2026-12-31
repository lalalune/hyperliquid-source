"""RE-011 #3918. MessagePack record and transaction-field dispatch. MIT."""
import argparse
import json
from pathlib import Path
import runpy

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
wire = runpy.run_path("research/work-items/RE-011-evm-wire-json-5b61290/census.py")
elf, old, outer, sha, rel = (wire[k] for k in ("elf", "old", "outer", "sha", "rel"))
WINDOW_PREFIX = "node115-evm-mp-signed-"
REF, VEC, RF, VF = 0x5b63fb0, 0x5b64380, 0x5b6c070, 0x5b69bb0
CASES = {
    REF: ("TransactionSigned FallibleWriter", 283),
    VEC: ("TransactionSigned Vec", 355),
    RF: ("TransactionWire field FallibleWriter", 533),
    VF: ("TransactionWire field Vec", 1251),
}
PATHS = {REF: [0x529c4db, 0x529c529, 0x529c64d], VEC: [0x529c67b]}
PAYLOADS = {RF: [0x5b5ea70, 0x5b5faa0, 0x5b5f410, 0x5b60150, 0x5b60c30],
            VF: [0x5b5ecf0, 0x5b5fd50, 0x5b5f6d0, 0x5b60450, 0x5b60850]}
outer["DATA"].update({0x93eaad: b"signature", 0x93eab6: b"transaction"})
wire["CALLS"].update({
    0x57ce100: "write_map_len", 0x57ceba0: "write_array_len",
    0x57cf860: "write_str", 0x57cf5d0: "write_str",
    0x4f014f0: "Signature", 0x4f012f0: "Signature",
    RF: "TransactionWire", VF: "TransactionWire",
    **{d: "Tx"+tag+"Wire" for dests in PAYLOADS.values()
       for d, tag in zip(dests, wire["TAGS"], strict=True)},
})


def load(folder):
    files = sorted((folder / "target/release/deps").glob("evm_ser_bin-*.rcgu.o"))
    return [elf.Obj(p) for p in files if any(key in p.name for key in
            ("evm_ser-", "evm_ser_wire-", "rmp", "alloy_primitives", "alloc-"))]


def select(objects, a):
    token = "TransactionSigned" if a in PATHS else "TransactionWire"
    item, = [(o, f) for o in objects for f in o.funcs
             if token in f[0] and "rmp_serde" in f[0] and "serialize" in f[0]
             and ("FallibleWriter" in f[0]) == (a in (REF, RF))
             and ("15serialize_field" in f[0] if a in PAYLOADS else "9serializeQ" in f[0])]
    return item


def inspect(t, md, objects, a, offset):
    name, size = CASES[a]
    obj, (symbol, b, fields, sec, pos) = select(objects, a)
    assert pos == 0 and obj.bytes(sec) == b and len(b) == size
    assert t.starts.count(a) == 1 and t.fde[a] == a+size
    raw = t.read(a, size)
    diff, mask = wire["shared"]["compare"](b, raw, fields)
    frame = wire["shared"]["frames"]["unwind"](t, a, obj, sec)
    assert frame["lsda"] is None
    ins = list(md.disasm(raw, a))
    assert sum(i.size for i in ins) == size
    ends = {i.address+i.size-a: i for i in ins}
    data, rels, helpers, refs, tails = [], [], {}, {}, []
    for x, k, s, add in fields:
        d = rel(t, a+x)
        i = ends[x+4]
        token = old["symbol_key"](obj, s)
        assert refs.setdefault(d, token) == token
        if k == 4:
            assert i.mnemonic in ("call", "jmp") and i.imm_size == 4 and i.operands[0].imm == d
            if i.mnemonic == "jmp":
                tails.append((i.address, d))
            if d in (RF, VF):
                owner, (j, p, _) = old["resolve"](objects, obj, s)
                selected, f = select(objects, d)
                assert selected is owner and f[3:] == (j, p)
            if d not in helpers:
                helpers[d] = wire["auxiliary"](t, objects, obj, s, d)
        else:
            assert k == 2 and i.mnemonic == "lea" and "rip" in i.op_str
            assert i.disp_size == 4 and i.address+i.size+i.disp == d
            if d in (0x93e278, 0x93e28c):
                data.append(wire["table"](t, objects, obj, s, d, a, sec, {v.address for v in ins}))
            else:
                data.append(outer["constant"](t, objects, obj, s, d))
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=token))
    assert len(refs) == len(set(refs.values()))
    if a in PATHS:
        assert (RF if a == REF else VF) in helpers
    else:
        table, = [item for item in data if "entries" in item]
        assert len(tails) == 5
        for label, d in zip(table["entries"], PAYLOADS[a], strict=True):
            pc, dest = next(v for v in tails if v[0] >= label["target"])
            assert dest == d
            label.update(tail_site=pc, payload=dest)
    wire["base"]["controls"](b, raw, rels, mask, t.read(a+1, size))
    print(f"{a:#x} {name} raw={size-len(diff)}/{size} fields={len(fields)} outside={size-len(mask)} unequal=0")
    for d, h in helpers.items():
        print(hex(d), h["source_size"], h["target_size"],
              "equal outside fields" if "raw_unequal" in h else "extent mismatch")
    return b, dict(start=a, end=a+size, source_offset=offset, symbol=symbol, name=name,
                   target_hex=raw.hex(), target_sha=sha(raw), source_body_sha256=sha(b), raw_unequal=diff,
                   relocations=rels, helpers=list(helpers.values()), data=data, unwind=frame)


def build_delta(records, bodies_sha, census_sha):
    root = HERE.relative_to(ROOT).as_posix()
    src, ev = root + "/bodies.bin", root + "/census.json"
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        w = dict(id=WINDOW_PREFIX + f"{a:x}", component="evm", target="node115",
                 label=f"{r['name']} MessagePack ({a:#x})",
                 start=a, end=r["end"], target_body_sha256=r["target_sha"],
                 source=dict(path=src, encoding="binary", offset=r["source_offset"],
                             length=r["end"]-a, body_sha256=r["source_body_sha256"]),
                 source_kind="Rust 1.95.0 ThinLTO wire reconstruction", evidence=ev,
                 boundary_basis="Complete #115 FDE, CFI, archive writer edges and equal STT_FUNC",
                 relocations=dict(path=ev, pointer=["records", i, "relocations"]))
        if a not in (REF, VEC):
            w["dependency"] = "vendored-crates"
        windows.append(w)
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("suffix")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    print("node115", elf.SHA)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    start = 0x529c420
    caller = list(md.disasm(t.read(start, t.fde[start]-start), start))
    edges = []
    for dest, pcs in PATHS.items():
        calls = [i for i in caller if i.mnemonic == "call" and i.imm_size == 4
                 and i.operands[0].imm == dest]
        assert [i.address for i in calls] == pcs
        edges.extend(dict(parent=start, pc=i.address, raw=i.bytes.hex(), target=dest) for i in calls)
    normal = load(args.folder / f"mp-{args.suffix}")
    wrong = load(args.folder / "mp-renamed")
    rows, bodies = [], bytearray()
    for a in CASES:
        body, row = inspect(t, md, normal, a, len(bodies))
        altered = select(wrong, a)[1][1]
        if a == VF:
            assert len(altered) == len(body)
            assert [x for x, pair in enumerate(zip(body, altered)) if pair[0] != pair[1]] == [144]
            assert not wire["shared"]["frames"]["matches"](altered, t.read(a, len(body)), row["relocations"])
            print("reject inline LegacX at +144", body[144], altered[144])
        else:
            assert body == altered
            try:
                inspect(t, md, wrong, a, len(bodies))
            except ValueError as exc:
                assert str(exc).endswith("b'LegacX'" if a == RF else "b'transactioX'")
                print("reject unchanged code", exc)
            else:
                raise AssertionError("accepted renamed key")
        bodies.extend(body)
        rows.append(row)
    report = (json.dumps(dict(target_sha256=elf.SHA, callers=edges, records=rows), indent=2, sort_keys=True)+"\n").encode()
    for file, content in [("bodies.bin", bodies), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted extent, all field omissions and all unmasked byte flips")
