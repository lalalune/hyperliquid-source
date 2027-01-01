"""RE-001 #3906. Clone reached from both lazy L1Map account entries. MIT."""
from pathlib import Path
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent/"RE-001-node115-l1map-vote-order/census.py"
spec = importlib.util.spec_from_file_location("entry_order", PRIOR)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
c, require = v.c, v.require
WINDOW_PREFIX = "node115-l1map-account-clone-"
START, END = 0x3f47190, 0x3f47358
LOC = 0x646f278
BASE = ROOT/"src/node115-base/src/l1_map.rs"
FLAGS = v.RUST + ["-Csymbol-mangling-version=v0"]
SLOTS = {0x64df830: 0x1680c10, 0x64df4c0: 0x1680cab, 0x64efa28: 0x5cad7b0,
         LOC: 0x4449e9, 0x647dc88: 0x4402cd, 0x64fda80: 0x44e9f40, 0x64df9f0: 0x5c87d50}
BINDINGS = [
    (66, 4, "clone_subtreeyAyj8_", 0x39256a0),
    (81, 4, "VecDequeTyAyj8_", 0x45802d0),
    (210, 4, "clone_subtreeyAyj2_", 0x3929940),
    (226, 4, "VecDequeTyAyj2_", 0x4580c30),
    (404, 2, ".data.rel.ro.", LOC),
    (410, 9, "unwrap_failed", 0x64df830),
    (417, 2, ".data.rel.ro.", LOC),
    (423, 9, "unwrap_failed", 0x64df830),
    (438, 4, "9Positions", 0x3f401a0),
    (446, 4, "_Unwind_Resume", 0x63f0a50),
    (452, 9, "panic_in_cleanup", 0x64df4c0),
]


def location(elf, tab, name):
    data = elf.get_section_by_name(name).data()
    r, = elf.get_section_by_name(".rela"+name).iter_relocations()
    require((r["r_offset"], r["r_info_type"]) == (0, 1), "Location relocation")
    sym = tab.get_symbol(r["r_info_sym"])
    start = r["r_addend"]
    src = elf.get_section(sym["st_shndx"]).data()[start:start+90]
    require(not sym["st_value"] and data == struct.pack("<QQII", 0, len(src), 306, 46), "Location")
    return src, data


def build(out, control=False, test=False):
    out.mkdir()

    def run(cmd):
        args = [str(arg) for arg in cmd]
        print(" ".join(args).replace(str(ROOT)+"/", ""), flush=True)
        subprocess.run(args, cwd=out, check=True)

    model = HERE/"model.rs"
    if control:
        old = "days: Days,"
        src = model.read_text()
        require(src.count(old) == 1, "control source")
        src = src.replace(old, "days: L1Map<u64, [u64; 2]>,")
        src = src.replace("#[derive(Clone, Default)]\nstruct Days(L1Map<u64, [u64; 2]>);\n", "")
        (out/"model.rs").write_text(src.replace("../../../src/node115-base/src/l1_map.rs", str(BASE)))
        model = "model.rs"
    run(FLAGS+["--crate-type=rlib", model, "-o", "libmodel.rlib"])
    run(FLAGS+["--crate-type=bin", "-Ccodegen-units=4", "--emit=obj", "--extern", "model=libmodel.rlib",
               HERE/"lazy.rs", "--out-dir", "."])
    if test:
        run(FLAGS+["--test", model, "-o", "unit"])
        run(["./unit", "--test-threads=1"])
    funcs = {}
    for path in sorted(out.glob("lazy.lazy.*rcgu.o")):
        with path.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                    continue
                if "7Account" in s.name and s.name.endswith("5clone5Clone5clone"):
                    clone = c.read_symbol(elf, tab, s)
                    loc = location(elf, tab, clone[2][4][3])
                if any(x in s.name for x in ("clone_subtree", "VecDeque", "9Positions", "or_insert_with")):
                    sec = elf.get_section(s["st_shndx"])
                    require(not s["st_value"] and sec.data_size == s["st_size"], "helper extent")
                    rel = elf.get_section_by_name(".rela"+sec.name)
                    ops = []
                    for r in rel.iter_relocations() if rel else []:
                        sym = tab.get_symbol(r["r_info_sym"])
                        ref = sym.name or elf.get_section(sym["st_shndx"]).name.removeprefix(".text.")
                        ops.append((r["r_offset"], r["r_info_type"], r["r_addend"], ref))
                    funcs[s.name] = (s.name, sec.data(), ops)
    callers = sorted((x for x in funcs.values() if "or_insert_with" in x[0]), key=lambda x: -len(x[1]))
    require(len(callers) == 2 and all(sum(op[3] == clone[0] for op in x[2]) == 1 for x in callers), "clone users")
    linked = {addr: funcs[op[3]] for op, (_, kind, _, addr) in zip(clone[2], BINDINGS, strict=True)
              if kind == 4 and addr != 0x63f0a50}
    linked.update(zip([0x3f19270, 0x3f198e0], callers, strict=True))
    return clone, loc, linked


def context(im, rows, loc):
    def raw(a, n):
        p = im.offset(a)
        return im.blob[p:p+n]

    with (ROOT/"artifacts/node/115/hl-node").open("rb") as f:
        elf = c.ELFFile(f)
        rels = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8 and r["r_offset"] in SLOTS}
        require(rels == SLOTS, "relative slots")
        stub = raw(0x63f0a50, 6)
        require(stub[:2] == b"\xff\x25" and 0x63f0a56+struct.unpack_from("<i", stub, 2)[0] == 0x64ee178, "PLT")
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
        require(r["r_info_type"] == 7 and elf.get_section_by_name(".dynsym").get_symbol(
                r["r_info_sym"]).name == "_Unwind_Resume", "resume")
    src, data = loc
    require(raw(SLOTS[LOC], len(src)) == src and raw(LOC, 24) == data, "map.rs:306:46")
    require(raw(0x4402cd, 24) == b"base/src/l1_map/entry.rs" and
            raw(0x647dc90, 16) == struct.pack("<QII", 24, 64, 17), "entry location")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    edges = {}
    for a, end, sites in [
            (0x4473d10, 0x44770e5, [(0x4474f28, 0x3cce350), (0x4474f3d, 0x3f198e0),
                                   (0x447501a, 0x3cce350), (0x4475031, 0x3f19270)]),
            (0x3f19270, 0x3f194b5, [(0x3f192cc, 0x4716be0), (0x3f192f9, START),
                                   (0x3f19347, 0x370b570), (0x3f19403, 0x4548610)]),
            (0x3f198e0, 0x3f19b24, [(0x3f1993b, 0x4716be0), (0x3f19968, START),
                                   (0x3f199b6, 0x370b570), (0x3f19a72, 0x4548610)])]:
        require(rows[a]["end"] == end, "caller FDE")
        ins = {i.address: i for i in cs.disasm(raw(a, end-a), a)}
        require(sum(i.size for i in ins.values()) == end-a, "caller decode")
        for site, dest in sites:
            op = ins[site]
            require(op.mnemonic == "call" and op.op_str == hex(dest) and dest in rows, "xref")
            edges[hex(site)] = dict(start=a, end=end, call=op.bytes.hex(), dest=dest)
    print(src.decode(), data.hex(), "verified calls", len(edges))
    return dict(slots=SLOTS, location=data.hex(), path=src.decode(), edges=edges, resume_stub=stub.hex())


def build_delta(records, bodies_sha, census_sha):
    rec, = records
    require((rec["start"], rec["end"]) == (START, END), "extent")
    require(rec.get("source_offset", 0) == 0, "source offset")
    path = HERE.relative_to(ROOT).as_posix()
    data, body = path+"/census.json", path+"/bodies.bin"
    window = dict(id=WINDOW_PREFIX+"3f47190", start=START, end=END, target="node115", component="fees",
                  label="Clone of two-map perp account on L1Map miss (layout witness, 0x3f47190)",
                  target_body_sha256=rec["target_body_sha256"], evidence=data,
                  source_kind="Rust derived Clone of account with two node115-base L1Maps, representative field types",
                  source=dict(path=body, offset=0, length=END-START, encoding="binary",
                              body_sha256=rec["source_body_sha256"]),
                  relocations=dict(path=data, pointer=["records", 0, "relocations"]),
                  boundary_basis="Whole #115 FDE and Rust STT_FUNC with two direct callers, CFI and LSDA")
    return dict(windows=[window], evidence_sha256={data: census_sha, body: bodies_sha})


def frame(im, row, cie, fde, table):
    return v.entry_frame(im, row, cie, fde, table, ("ff9b2901", 48, 68))


def main():
    im = c.load_image(expected=c.TARGET)
    print("RE-001 #3906 node115", c.TARGET, "capstone", capstone.__version__, flush=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    for path in [BASE, HERE/"model.rs", HERE/"lazy.rs", PRIOR, v.ring.COMMON]:
        print(path.relative_to(ROOT), c.digest(path.read_bytes()))
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        first = build(d/"first", test=True)
        require(first == build(d/"second"), "clean build disagreement")
        func, loc, others = first
        ctrl, _, _ = build(d/"plain", control=True)
    fields = []
    for (_, _, _, ref), (off, kind, role, addr) in zip(func[2], BINDINGS, strict=True):
        require(role in ref, "symbol role")
        fields.append((off, kind, -4, ref, addr))
    require(func[2][4][3] == func[2][6][3] and "drop_in_place" in func[2][8][3], "location or cleanup")
    require(rows[START]["end"] == END, "clone FDE")
    record = v.compare_body(im, rows, START, func, fields, frame)
    record["source_offset"] = 0
    require([int(a, 16) for a in record["same_shape"]] ==
            [0x2cd7450, START, 0x44e8ae0, 0x5659c30, 0x5b56360], "shape census")
    destinations = {}
    for key in record["same_shape"]:
        a = int(key, 16)
        destinations[key] = [a+off+4+struct.unpack_from("<i", im.blob, im.offset(a)+off)[0]
                             for off, *_ in fields]
    require([k for k, vlist in destinations.items() if vlist == [f[-1] for f in fields]] == [hex(START)],
            "unique full binding")
    record["shape_destinations"] = destinations
    context_data = context(im, rows, loc)
    skip = {i for j, *_ in fields for i in range(j, j+4)}
    diff = [i for i, (x, y) in enumerate(zip(ctrl[1], func[1], strict=True)) if x != y and i not in skip]
    require(len(diff) == 14 and diff[0] == 142 and [o[:3] for o in ctrl[2]] == [o[:3] for o in func[2]],
            "bare map control")
    print("bare map non-field differences", diff)
    related = {}
    for a, (name, b, ops) in others.items():
        p = im.offset(a)
        target = im.blob[p:p+rows[a]["end"]-a]
        exclude = {i for j, *_ in ops for i in range(j, j+4)}
        mismatch = sum(x != y and i not in exclude for i, (x, y) in enumerate(zip(b, target)))
        print("uncredited", hex(a), len(b), "vs", len(target), "common-prefix differences", mismatch)
        related[hex(a)] = dict(row=rows[a], symbol=name, source=b.hex(), target=target.hex(), ops=ops,
                               unequal_common_nonfield=mismatch)
    doc = dict(target_sha256=c.TARGET, records=[record], context=context_data, related=related,
               control=dict(symbol=ctrl[0], source=ctrl[1].hex(), ops=ctrl[2], differences=diff))
    for path, data in [(HERE/"bodies.bin", func[1]), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
