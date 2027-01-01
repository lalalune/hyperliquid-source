"""RE-001, static node #115 order book destructor comparison."""
import argparse
import importlib.util
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PAIRED = HERE.parent / "RE-001-node115-paired-level-maps"
spec = importlib.util.spec_from_file_location("paired_maps", PAIRED / "census.py")
paired = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paired)
from byte_progress import compare
from fde_extents import eh_frame_records

check, sha = paired.check, paired.sha
DIGEST = paired.DIGEST
WINDOW_PREFIX = "node115-book-outer-drop-"
REGISTER = [0x187c3d0, 0x18aab80, 0x1db8440]
IDX = HERE.parent / "RE-001-node115-fam-a-type-drop-glue/harness"
INDEX = "cargo +1.95.0 build --release --offline --locked -j4 -p indexmap"
BUILD = paired.BUILD.split(" -Cllvm")[0]
LAYOUT = (168, 0, 56, 128, 232, 272, 88, 128, 280, 216)
FREE, PANIC, RESUME = paired.FREE, paired.PANIC, paired.RESUME
ADD, BUCKETS, LAYOUT_ADD = 0x64df520, 0x64459b0, 0x6445938


def compile_probe(jem_dir, index_dir):
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as path:
        cmd = BUILD.split()
        for dep, name in [(jem_dir, "tikv_jemallocator"), (index_dir, "indexmap")]:
            dep = dep / "release/deps"
            lib, = dep.glob(f"lib{name}-*.rlib")
            cmd.extend(["-L", f"dependency={dep}", "--extern", f"{name}={lib}"])
        subprocess.run(cmd + [str(HERE.relative_to(ROOT)/"probe.rs"), "--out-dir", path],
                       cwd=ROOT, check=True)
        found, layouts, locations = [], [], {}
        for file in Path(path).glob("probe.probe.*.rcgu.o"):
            obj = file.read_bytes()
            elf = ELFFile(BytesIO(obj))
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym.name.startswith("anon.") and sym["st_size"] == 24:
                    locations[sym.name] = obj
                if sym.name == "LAYOUT" and sym["st_size"]:
                    layouts.append(struct.unpack("<10Q", elf.get_section(sym["st_shndx"]).data()))
                if "probe..Outer$GT$" in sym.name and sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                    found.append((obj, sym.name))
        check(layouts == [LAYOUT], "layout drift")
        item, = found
        return (*item, locations)


def peers(data, index):
    # Separate target-only control. No bytes here contribute to a source mask.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    seen = {}

    def shape(va):
        end = index[va]["end"]
        body = bytearray(data[va-4096:end-4096])
        edges = []
        for ins in md.disasm(bytes(body), va):
            if ins.bytes[0] in (0xe8, 0xe9) and not va <= ins.operands[0].imm < end:
                off, dst = ins.address-va+1, ins.operands[0].imm
                check(ins.size == 5, "branch")
            elif any(o.type == 3 and o.mem.base == capstone.x86.X86_REG_RIP for o in ins.operands):
                off, dst = ins.address-va+ins.disp_offset, ins.address+ins.size+ins.disp
                check(ins.disp_size == 4, "RIP field")
            else:
                continue
            edges.append((off, dst))
            body[off:off+4] = bytes(4)
        check(ins.address+ins.size == end, "incomplete disassembly")
        return body, edges

    def visit(a, b):
        if a == b or (a, b) in seen:
            return
        x, left = shape(a)
        y, right = shape(b)
        check(x == y, "different callee bodies")
        seen[a, b] = dict(a=a, b=b, size=len(x), shape_sha256=sha(x), left=left, right=right)
        for (i, p), (j, q) in zip(left, right, strict=True):
            check(i == j, "unpaired edge")
            visit(p, q)

    for a in REGISTER[:-1]:
        visit(a, REGISTER[-1])
    check(len(seen) == 20, "peer graph")
    return list(seen.values())


def analyze(data, obj, name, sources):
    _, frames = eh_frame_records(data)
    index = {f["start"]: f for f in frames}
    node = ELFFile(BytesIO(data))
    section = node.get_section_by_name(".text")
    text, base = section.data(), section["sh_addr"]
    check(base - section["sh_offset"] == 4096, "file mapping")
    dyn = {a: v for a, typ, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
           if typ == 8}
    elf = ELFFile(BytesIO(obj))
    syms = elf.get_section_by_name(".symtab")
    sym, = syms.get_symbol_by_name(name)
    sec = elf.get_section(sym["st_shndx"])
    body = sec.data()
    check(sec.name == ".text."+name and sym["st_value"] == 0 and len(body) == sym["st_size"] == 837,
          "whole symbol")
    table = elf.get_section_by_name(".rela"+sec.name)
    masks, labels = [], []
    for r in table.iter_relocations():
        off, kind = r["r_offset"], r["r_info_type"]
        symbol = syms.get_symbol(r["r_info_sym"])
        label = symbol.name or elf.get_section(symbol["st_shndx"]).name
        check(body[off:off+4] == bytes(4) and r["r_addend"] == -4, "operand")
        masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
        labels.append(label)
    check(len(masks) == 31, "field count")
    got = {FREE: (0x635de30, "_rjem_sdallocx"), PANIC: (0x1680cab, "panic_in_cleanup"),
           ADD: (0x1681da0, "panic_const_add_overflow")}
    check(all(dyn[a] == dst for a, (dst, _) in got.items()), "runtime slot")
    locations = []
    for i, addr, line, col in [(11, BUCKETS, 2489, 9), (12, LAYOUT_ADD, 169, 43)]:
        owner = ELFFile(BytesIO(sources[labels[i]]))
        local = owner.get_section_by_name(".symtab")
        loc, = local.get_symbol_by_name(labels[i])
        ls = owner.get_section(loc["st_shndx"])
        r, = owner.get_section_by_name(".rela"+ls.name).iter_relocations()
        check(r["r_info_type"] == 1 and not r["r_offset"], "path pointer")
        path = local.get_symbol(r["r_info_sym"])
        start = path["st_value"] + r["r_addend"]
        _, n, l, c = struct.unpack("<QQII", ls.data())
        src = owner.get_section(path["st_shndx"]).data()[start:start+n]
        pos, = node.address_offsets(addr)
        _, m, u, v = struct.unpack_from("<QQII", data, pos)
        off, = node.address_offsets(dyn[addr])
        suffix = b"/hashbrown-0.15.2/src/raw/mod.rs"
        check((l, c) == (u, v) == (line, col) and src.endswith(suffix)
              and data[off:off+m].endswith(suffix) and labels[i] == labels[i+3], "hashbrown Location")
        locations.append(dict(address=addr, line=line, column=col, suffix=suffix.decode(),
                              compiled_path_length=n, target_path_length=m))
    ref = json.loads((PAIRED/"census.json").read_text())
    check(ref["target_sha256"] == DIGEST, "paired provenance")
    records = []
    for va, sides, tree, ring, first, buckets, second, slab, last in [
        (0x187c3d0, 0x1882af0, 0x247dc00, 0x24fc560, 0x1884440, 0x1881840, 0x187bb00, 0x187bf30, 0x1883d30),
        (0x18aab80, 0x187e0c0, 0x2471170, 0x24fb750, 0x1884440, 0x1881840, 0x187bb00, 0x187bf30, 0x1883cc0),
        (0x1db8440, 0x1d97200, 0x2471170, 0x24fb750, 0x1d9cd10, 0x1d9a580, 0x1d94cf0, 0x1d950c0, 0x1d9c670),
    ]:
        frame = index[va]
        check(frame["end"] == va+837, "extent")
        raw = data[va-4096:frame["end"]-4096]
        result = compare(body, raw, masks)
        check(result["relocation_qualified"], "outside fields")
        related, = [r for r in ref["records"] if r["start"] == sides]
        check(related["parent"] == va and related["target_body_sha256"] ==
              sha(data[sides-4096:sides-4096+417]), "paired sides")
        track = 0x22fa200
        targets = [sides, FREE, FREE, FREE, track, FREE, FREE, FREE, tree, ring, FREE,
                   BUCKETS, LAYOUT_ADD, ADD, BUCKETS, LAYOUT_ADD, ADD, FREE, RESUME, first,
                   buckets, PANIC, FREE, second, track, FREE, slab, last, RESUME, PANIC, PANIC]
        calls = {sides: ("probe..State",417), track: ("Bucket",345), tree: ("BTreeMap",203),
                 ring: ("VecDeque",262), first: ("IndexMap",180), buckets: ("Bucket",195),
                 second: ("IndexMap",307), slab: ("Slab",167), last: ("L1Map",102)}
        edges = []
        for field, label, dst in zip(masks, labels, targets, strict=True):
            pos, k = field["offset"], field["kind"]
            paired.destination(raw, va, pos, dst)
            if dst in calls:
                hint, length = calls[dst]
                check(k == 4 and hint in label and index[dst]["end"] == dst+length, "direct call")
            elif dst in got:
                check(k == 9 and label.endswith(got[dst][1]), "runtime symbol")
            elif dst == RESUME:
                check(k == 4 and label == "_Unwind_Resume", "resume")
            else:
                check(k == 2 and dst in (BUCKETS, LAYOUT_ADD), "location")
            edges.append(dict(symbol=label, destination=dst, operand=va+pos, field=raw[pos:pos+4].hex()))
            bad = bytearray(raw)
            bad[pos] ^= 1
            check(compare(body,bad,masks)["relocation_qualified"], "masked control")
            try:
                paired.destination(bad, va, pos, dst)
            except ValueError:
                continue
            raise ValueError("redirect accepted")
        check(not compare(bytes([body[0]^1])+body[1:],raw,masks)["relocation_qualified"], "opcode")
        try:
            compare(body[:-1], raw, masks)
        except ValueError:
            pass
        else:
            raise ValueError("short symbol")
        callers = paired.incoming(text, base, va, frames)
        records.append(dict(**frame, name=name, **result, edges=edges, callers=callers,
                            source_body_sha256=sha(body), target_body_sha256=sha(raw), source_offset=0,
                            relocations=masks, **unwind(elf, sym, frame, data)))
    return body, records, locations, peers(data, index)


def unwind(elf, sym, frame, data):
    tab = elf.get_section_by_name(".symtab")
    reloc = elf.get_section_by_name(".rela.eh_frame")
    refs = {r["r_offset"]: tab.get_symbol(r["r_info_sym"])["st_shndx"]
            for r in reloc.iter_relocations() if r["r_info_type"] == 2 and r["r_addend"] == 0}
    off, = [p for p, idx in refs.items() if idx == sym["st_shndx"]]
    src = paired.frame_at(elf.get_section_by_name(".eh_frame").data(), off-8)
    dst = paired.frame_at(data, frame["fde"])
    lsda = elf.get_section(refs[off+9])
    check(lsda.name == ".gcc_except_table." + sym.name and len(lsda.data()) == 88,
          "LSDA reference")
    pos = frame["lsda"]
    check(data[pos:pos+len(lsda.data())] == lsda.data(), "exception table")
    check(src[12:17] == dst[12:17] == struct.pack("<IB",sym["st_size"],4)
          and src[21:].rstrip(b"\0") == dst[21:].rstrip(b"\0"), "CFI program")
    return dict(object_frame=src.hex(), target_frame=dst.hex(), lsda_hex=lsda.data().hex())


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        if r["start"] not in REGISTER:
            continue
        check(r["relocation_qualified"], "unqualified")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label="core drop_in_place, book layout with two level maps, IndexMaps and order slab",
                            component="foundation", dependency="rust-core", target="node115", start=r["start"], end=r["end"],
                            target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="sysroot-crate rebuild",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence,
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    check(len(windows) == len(REGISTER), "missing registered drop")
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/genesis-drop-deps")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "node #115 digest")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "compiler")
    deps = args.target_dir.resolve()
    idx = ROOT/"work/book-outer-index"
    subprocess.run(paired.CARGO.split()+["--target-dir",deps],cwd=paired.HARNESS,check=True)
    subprocess.run(INDEX.split()+["--target-dir",idx], cwd=IDX, check=True,
                   env=dict(os.environ, RUSTFLAGS=f"--remap-path-prefix={ROOT}=."))
    build = compile_probe(deps, idx)
    check(build == compile_probe(deps, idx), "repeat")
    blob, results, locations, graphs = analyze(data, *build)
    paths = [HERE/"probe.rs", ROOT/"src/node115-base/src/l1_map.rs", PAIRED/"census.py",
             PAIRED/"census.json", paired.HARNESS/"Cargo.lock", IDX/"Cargo.lock", IDX/"Cargo.toml"]
    doc = dict(target_sha256=DIGEST, compiler=version, command=BUILD, builds=2,
               inputs={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths},
               layout=LAYOUT, records=results, locations=locations, peer_check=graphs)
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        path = HERE / name
        if args.generate:
            path.write_bytes(payload)
        check(path.read_bytes() == payload, "stale " + name)
    print("RE-001 #115", DIGEST, "two identical builds")
    for r in results:
        print(hex(r["start"]), r["raw_equal_bytes"], "/ 837 raw,", len(r["callers"]),
              "direct references, 713/713 outside 31 fields")
    print("20 peer checks, three opcode and truncation checks, 93 redirected fields passed")
    if args.register:
        from register_census_delta import register
        register(HERE)
        root = ROOT/"research/byte-windows.json"
        path = ROOT/"research/byte-windows/dep-rust-core-02.json"
        reg, shard = [json.loads(p.read_bytes()) for p in (root, path)]
        rows = reg["windows"][-len(REGISTER):]
        check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in REGISTER],
              "unexpected registration")
        check(str(path.relative_to(ROOT)) in reg["shards"], "missing shard")
        shard["windows"].extend(rows)
        del reg["windows"][-len(REGISTER):]
        for file, payload in ((root,reg),(path,shard)):
            file.write_text(json.dumps(payload, separators=(",", ":")) + "\n")
