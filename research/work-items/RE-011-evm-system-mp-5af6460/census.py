"""RE-011 #3918. SystemTx MessagePack writers. MIT."""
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
WINDOW_PREFIX = "node115-evm-system-mp-"
VEC, REF = 0x5af6460, 0x5af6860
CASES = {VEC: ("SystemTx via Vec", 684), REF: ("SystemTx via FallibleWriter", 840)}
SITES = [(0x527d2d0, pc, "call", REF) for pc in (0x527d38f, 0x527d3d9, 0x527d4fd)]
SITES.append((0x527d2d0, 0x527d52b, "call", VEC))
outer["DATA"].update({0x93ea79: b"tx", 0x93ea7b: b"receipt", 0x459f2c: b"from"})
wire["CALLS"].update({
    0x57ce100: "write_map_len", 0x57ceba0: "write_array_len", 0x57cf860: "write_str",
    0x5b69bb0: "TransactionWire", 0x5b6c070: "TransactionWire",
    0x5b5e2e0: "Receipt", 0x5b5dfe0: "Receipt", 0x5963650: "finish_grow",
    0x4e2e020: "FixedBytesKj14", 0x4e2e850: "FixedBytesKj14",
})


def load(folder):
    return [elf.Obj(p) for p in sorted(folder.glob("evm_ser.*.rcgu.o"))]


def select(objects, a):
    ty = CASES[a][0].split()[0]
    item, = [(o, f) for o in objects for f in o.funcs
             if ty in f[0] and "rmp_serde" in f[0] and "9serializeQ" in f[0]
             and ("FallibleWriter" in f[0]) == (a == REF)]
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
    data, rels, helpers, refs = [], [], {}, {}
    for x, k, s, add in fields:
        d = rel(t, a+x)
        i = ends[x+4]
        token = old["symbol_key"](obj, s)
        assert refs.setdefault(d, token) == token
        if k == 4:
            assert i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm == d
            if d not in helpers:
                helpers[d] = wire["auxiliary"](t, objects, obj, s, d)
            if d in (0x5b69bb0, 0x5b6c070):
                assert d == (0x5b69bb0 if a == VEC else 0x5b6c070)
                assert "15serialize_field" in token and "raw_unequal" in helpers[d]
                assert ("FallibleWriter" in token) == (a == REF)
        else:
            assert k == 2 and i.mnemonic == "lea" and "rip" in i.op_str
            assert i.disp_size == 4 and i.address+i.size+i.disp == d
            data.append(outer["constant"](t, objects, obj, s, d))
        rels.append(dict(offset=x, width=4, kind=k, addend=add, target=d, object_symbol=token))
    assert len(refs) == len(set(refs.values()))
    assert (0x5b69bb0 if a == VEC else 0x5b6c070) in helpers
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
    start = 0x527d2d0
    caller = list(md.disasm(t.read(start, t.fde[start] - start), start))
    assert sum(i.size for i in caller) == t.fde[start] - start
    actual = [(start, i.address, i.mnemonic, i.operands[0].imm) for i in caller
              if i.mnemonic == "call" and i.imm_size == 4 and i.operands[0].imm in CASES]
    assert actual == SITES
    ins = {i.address: i for i in caller}
    edges = [dict(parent=start, pc=pc, raw=ins[pc].bytes.hex(), target=dest)
             for _, pc, _, dest in actual]
    for pc, reg in [(0x527d3ec, "r12"), (0x527d553, "r14")]:
        i = ins[pc]
        assert i.mnemonic == "add" and i.reg_name(i.operands[0].reg) == reg and i.operands[1].imm == 288
    print("0x527d2d0 four calls, stride 288 at 0x527d3ec and 0x527d553")
    normal = load(args.folder / f"st-{args.suffix}")
    wrong = load(args.folder / "st-renamed")
    rows, bodies = [], bytearray()
    for a in CASES:
        body, row = inspect(t, md, normal, a, len(bodies))
        if a == VEC:
            changed = select(wrong, a)[1][1]
            assert changed == body[:178] + b"X" + body[179:] and body[178] == ord("t")
            assert t.read(a+178, 1) == b"t"
            print("reject changed receipt immediate at +178")
        else:
            assert body == select(wrong, a)[1][1]
            try:
                inspect(t, md, wrong, a, len(bodies))
            except ValueError as exc:
                assert str(exc).endswith("b'receipX'")
                print("reject unchanged code", exc)
            else:
                raise AssertionError("accepted renamed key")
        bodies.extend(body)
        rows.append(row)
    pairs = {(r["object_symbol"], r["target"]) for row in rows for r in row["relocations"]}
    assert len(pairs) == len({s for s, _ in pairs}) == len({d for _, d in pairs}) == 14
    print("14 unique symbol/destination pairs across 25 relocations")
    report = (json.dumps(dict(target_sha256=elf.SHA, callers=edges, records=rows), indent=2, sort_keys=True)+"\n").encode()
    # Path-dependent ThinLTO promotion suffixes affect names only. All symbol resolution above uses raw names.
    report = re.sub(rb"\.llvm\.[0-9]+(?=\x22)", b"", report)
    for file, content in [("bodies.bin", bodies), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted extent, all field omissions and all unmasked byte flips")
