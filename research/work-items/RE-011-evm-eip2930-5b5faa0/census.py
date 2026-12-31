"""RE-011 #3918. Legacy and Eip2930 MessagePack payload and address writer. MIT."""
import argparse
import json
import re
from pathlib import Path
import runpy
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
wire = runpy.run_path("research/work-items/RE-011-evm-wire-json-5b61290/census.py")
elf, old, outer, sha, rel = (wire[k] for k in ("elf", "old", "outer", "sha", "rel"))
WINDOW_PREFIX = "node115-evm-eip2930-mp-"
REF, VEC, ADDRESS = 0x5b5faa0, 0x5b5fd50, 0x4e2e020
LEG_REF, LEG_VEC = 0x5b5ea70, 0x5b5ecf0
CASES = {
    REF: ("TxEip2930Wire via FallibleWriter", 674),
    VEC: ("TxEip2930Wire via Vec", 1015),
    LEG_REF: ("TxLegacyWire via FallibleWriter", 640),
    LEG_VEC: ("TxLegacyWire via Vec", 1169),
    ADDRESS: ("Alloy FixedBytes<20> via Vec", 990),
}
SITES = [(0x5b6c070, 0x5b6c105, "jmp", LEG_REF), (0x5b69bb0, 0x5b69c5b, "jmp", LEG_VEC),
         (LEG_VEC, LEG_VEC+606, "call", ADDRESS),
         (0x5b6c070, 0x5b6c245, "jmp", REF), (0x5b69bb0, 0x5b69e22, "jmp", VEC),
         (VEC, VEC+524, "call", ADDRESS)]
outer["DATA"].update({0x455d40: b"0123456789abcdef", 0x93e359: b"AccessList"})
wire["CALLS"].update({
    0x4efffd0: "optional9serialize", 0x57cdfd0: "write_map_len", 0x57cee80: "write_array_len",
    0x57ce100: "write_map_len", 0x57ceba0: "write_array_len",
    0x57cf860: "write_str", 0x57cf5d0: "write_str",
    0x4fb2950: "UintKj40", 0x4fb2d10: "UintKj40",
    0x4f000d0: "wide9serialize", 0x4f00770: "wide9serialize",
    ADDRESS: "FixedBytesKj14", 0x4e2e850: "FixedBytesKj14",
    0x52f0170: "serialize_none", 0x52f0080: "serialize_none", 0x4ef75a0: "encode_ssse3",
    **{a: "serialize_field" for a in (0x5b69430, 0x5b691e0, 0x5b69050, 0x5b694f0, 0x5b6b8c0, 0x5b68c60)}
})
GOT = {0x64dfa60: ("mov", "cache5CACHE", 0x6500098),
       0x64dfa68: ("call", "detect_and_initialize", 0x5cadd50)}


def load(folder):
    return [elf.Obj(p) for p in sorted(folder.glob("evm_ser.*.rcgu.o"))]


def select(objects, a):
    if a == ADDRESS:
        obj, fn = select(objects, VEC)
        (_, k, s, add), = [r for r in fn[2] if r[0] == 525]
        assert (k, add) == (4, -4)
        return old["fn_at"](objects, obj, s)
    ty = CASES[a][0].split()[0]
    item, = [(o, f) for o in objects for f in o.funcs
             if ty in f[0] and "rmp_serde" in f[0] and "9serializeQ" in f[0]
             and ("FallibleWriter" in f[0]) == (a in (REF, LEG_REF))]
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
    data, rels, helpers, refs, got = [], [], {}, {}, {}
    for x, k, s, add in fields:
        d = rel(t, a+x)
        i = ends[x+4]
        token = old["symbol_key"](obj, s)
        assert refs.setdefault(d, token) == token
        if k == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
            if d not in helpers:
                helpers[d] = wire["auxiliary"](t, objects, obj, s, d)
            if d in (0x5b691e0, 0x5b6b8c0):
                q, f = old["fn_at"](objects, obj, s)
                assert "AccessList" in f[0]
                for y, kind, sub, _ in f[2]:
                    if kind == 2:
                        data.append(outer["constant"](t, objects, q, sub, rel(t, d+y)))
        else:
            assert "rip" in i.op_str and i.disp_size == 4 and i.address+i.size+i.disp == d
            if k == 9:
                mnemonic, role, dest = GOT[d]
                assert i.mnemonic == mnemonic and role in token and t.rel[d] == dest
                got[d] = dest
            else:
                assert k == 2 and i.mnemonic == "lea"
                data.append(outer["constant"](t, objects, obj, s, d))
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=token))
    assert len(refs) == len(set(refs.values()))
    wire["base"]["controls"](b, raw, rels, mask, t.read(a+1, size))
    print(f"{a:#x} {name} raw={size-len(diff)}/{size} fields={len(fields)} outside={size-len(mask)} unequal=0")
    for d, h in helpers.items():
        print(hex(d), h["source_size"], h["target_size"],
              "equal outside fields" if "raw_unequal" in h else "extent mismatch")
    return b, dict(start=a, end=a+size, source_offset=offset, symbol=symbol, name=name,
                   target_hex=raw.hex(), target_sha=sha(raw), source_body_sha256=sha(b), raw_unequal=diff,
                   relocations=rels, helpers=list(helpers.values()), data=data, got=got, unwind=frame)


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
        if a == ADDRESS:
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
    edges = []
    for start, pc, op, dest in SITES:
        assert start <= pc <= t.fde[start]-5
        i = list(md.disasm(t.read(start, pc+5-start), start))[-1]
        assert (i.address, i.mnemonic, i.imm_size, i.operands[0].imm) == (pc, op, 4, dest)
        edges.append(dict(parent=start, pc=pc, raw=i.bytes.hex(), target=dest))
    normal = load(args.folder / f"full-{args.suffix}")
    wrong = load(args.folder / "full-renamed")
    rows, bodies = [], bytearray()
    for a in CASES:
        body, row = inspect(t, md, normal, a, len(bodies))
        if a == LEG_VEC:
            changed = select(wrong, a)[1][1]
            assert changed == body[:502] + b"X" + body[503:] and body[502] == ord("s")
            assert t.read(a+502, 1) == b"s"
            print("reject changed gas immediate at +502")
        elif a != ADDRESS:
            assert body == select(wrong, a)[1][1]
            try:
                inspect(t, md, wrong, a, len(bodies))
            except ValueError as exc:
                assert str(exc).endswith("b'gaX'")
                print("reject unchanged code", exc)
            else:
                raise AssertionError("accepted renamed key")
        bodies.extend(body)
        rows.append(row)
    for a, x in [(VEC, 525), (LEG_VEC, 607)]:
        o, f = select(normal, a)
        s, = [r[2] for r in f[2] if r[0] == x]
        assert old["fn_at"](normal, o, s) == select(normal, ADDRESS)
    peers = []
    for variant, ref, vec in [("Eip1559", 0x5b5f410, 0x5b5f6d0), ("Eip4844", 0x5b60150, 0x5b60450),
                              ("Eip7702", 0x5b60c30, 0x5b60850)]:
        for a in (ref, vec):
            ty = "Tx" + variant + "Wire"
            (o, (_, code, fields, sec, pos)), = [(o, f) for o in normal for f in o.funcs
                if ty in f[0] and "rmp_serde" in f[0] and "9serializeQ" in f[0]
                and ("FallibleWriter" in f[0]) == (a == ref)]
            assert pos == 0 and o.bytes(sec) == code and t.fde[a]-a == len(code)
            raw = t.read(a, len(code))
            diff, mask = wire["shared"]["compare"](code, raw, fields)
            wire["shared"]["frames"]["unwind"](t, a, o, sec)
            print(f"control {a:#x} {ty} raw={len(code)-len(diff)}/{len(code)} outside={len(code)-len(mask)}")
            peers.append(dict(start=a, name=ty, source_sha=sha(code), target_sha=sha(raw),
                              size=len(code), raw_unequal=diff, offsets=[x for x, *_ in fields]))
    report = (json.dumps(dict(target_sha256=elf.SHA, callers=edges, controls=peers, records=rows), indent=2, sort_keys=True)+"\n").encode()
    # Path-dependent ThinLTO promotion suffixes affect names only. All symbol resolution above uses raw names.
    report = re.sub(rb"\.llvm\.[0-9]+(?=\x22)", b"", report)
    for file, content in [("bodies.bin", bodies), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted extent, all field omissions and all unmasked byte flips")
