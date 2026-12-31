"""RE-011 #3918. MessagePack wide quantity via both writers. MIT."""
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
WINDOW_PREFIX = "node115-evm-wide-mp-"
WIDE, VEC = 0x4f00770, 0x4f000d0
CASES = {WIDE: ("Alloy u128 quantity via FallibleWriter", 417), VEC: ("Alloy u128 quantity via Vec", 565)}
SITES = [(0x5b5faa0, 0x5b5fbde, "call", WIDE), (0x5b5ea70, 0x5b5ebac, "call", WIDE),
         (0x5b5fd50, 0x5b5fecb, "call", VEC), (0x5b5ecf0, 0x5b5eea0, "call", VEC)]
wire["CALLS"].update({0x57cf5d0: "write_str", 0x57cf860: "write_str", 0x57cf4b0: "write_bin"})
GOT = {0x64df6f0: ("call", "fmt5write", 0x1680500),
       0x64df480: ("call", "_rjem_malloc", 0x6355830),
       0x64df4a0: ("call", "_rjem_sdallocx", 0x635de30),
       0x64df498: ("call", "handle_error", 0x141e264),
       0x64df6a0: ("call", "unwrap_failed", 0x1680c30)}


def select(objects, a):
    item, = [(o, f) for o in objects for f in o.funcs
             if "4wide9serializeQ" in f[0] and "rmp_serde" in f[0] and ("FallibleWriter" in f[0]) == (a == WIDE)]
    return item


def inspect(t, md, objects, a, offset):
    name, size = CASES[a]
    obj, (symbol, b, fields, sec, pos) = select(objects, a)
    assert pos == 0 and obj.bytes(sec) == b and len(b) == size
    assert t.starts.count(a) == 1 and t.fde[a] == a+size
    raw = t.read(a, size)
    diff, mask = wire["shared"]["compare"](b, raw, fields)
    frame = wire["shared"]["frames"]["unwind"](t, a, obj, sec)
    expected = ("0x380e4c", 24) if a == WIDE else ("0x380e38", 20)
    assert (frame["lsda"], len(bytes.fromhex(frame["table"]))) == expected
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
            if d == 0x63f0a50:
                assert token == "_Unwind_Resume" and t.read(d, 2) == b"\xff\x25"
                assert rel(t, d+2) == 0x64ee178
                image = wire["ELFFile"](wire["BytesIO"](t.raw))
                slot, = [r for r in image.get_section_by_name(".rela.plt").iter_relocations()
                         if r["r_offset"] == 0x64ee178]
                assert slot["r_info_type"] == 7
                assert image.get_section_by_name(".dynsym").get_symbol(slot["r_info_sym"]).name == token
                got[0x64ee178] = token
            else:
                helpers[d] = wire["auxiliary"](t, objects, obj, s, d)
        else:
            assert "rip" in i.op_str and i.disp_size == 4 and i.address+i.size+i.disp == d
            if k == 9:
                mnemonic, role, dest = GOT[d]
                assert i.mnemonic == mnemonic and role in token and t.rel[d] == dest
                got[d] = dest
            else:
                assert k == 2 and i.mnemonic == "lea"
                if d in (0x649fc48, 0x649f930, 0x64a1df8):
                    data.append(wire["descriptor"](t, objects, obj, s, d))
                elif d == 0x4fb1750:
                    helpers[d] = wire["auxiliary"](t, objects, obj, s, d)
                else:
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
    folder = args.folder / f"uint-{args.suffix}" / "obj"
    objects = [elf.Obj(p) for p in sorted(folder.glob("evm_ser.*.rcgu.o"))]
    bodies, row = inspect(t, md, objects, WIDE, 0)
    folder = args.folder / f"vec-{args.suffix}" / "obj"
    objects = [elf.Obj(p) for p in sorted(folder.glob("evm_ser.*.rcgu.o"))]
    second, vec = inspect(t, md, objects, VEC, len(bodies))
    bodies += second
    report = (json.dumps(dict(target_sha256=elf.SHA, callers=edges, records=[row, vec]), indent=2, sort_keys=True)+"\n").encode()
    # Path-dependent ThinLTO promotion suffixes affect names only. All symbol resolution above uses raw names.
    report = re.sub(rb"\.llvm\.[0-9]+(?=\x22)", b"", report)
    for file, content in [("bodies.bin", bodies), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted extent, all field omissions and all unmasked byte flips")
