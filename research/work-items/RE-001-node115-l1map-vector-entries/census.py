"""RE-001 #3906. Vector-valued L1Map entries. MIT."""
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
PRIOR = ROOT/"research/work-items"/"RE-001-node115-l1map-vote-order/census.py"
spec = importlib.util.spec_from_file_location("entry_order", PRIOR)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
c, require = v.c, v.require
WINDOW_PREFIX = "node115-foundation-vector-entries-"
BASE = ROOT/"src/node115-base/src/l1_map.rs"
CLEAN = ROOT/"research/work-items/RE-001-node115-oracle-row-cleanup"
NESTED = 0x3dc6170
KEYS = ROOT/"research/work-items/RE-001-i3920-hip3-check-and-subdeployers/subdeployers.rs"
TIME, FLAG, COLLECT = 0x3ccfa20, 0x3cd5c20, 0x3dbe210
FREE, RESUME = 0x64df4a0, 0x63f0a50
FIELDS = {TIME: [
    (194, "SpecFromIter", 0x3dc1f20), (319, "dying_next", 0x390ae50),
    (346, "_rjem_sdallocx", FREE), (399, "dying_next", 0x390ae50),
    (472, "binary_search_by", 0x4552940), (553, "FromIterator", 0x38907e0),
    (796, "_rjem_sdallocx", FREE), (877, "_rjem_sdallocx", FREE),
    (940, "dying_next", 0x390ae50), (973, "_rjem_sdallocx", FREE),
    (1042, "dying_next", 0x390ae50), (1458, "_rjem_sdallocx", FREE),
    (1503, "_Unwind_Resume", RESUME), (1539, "_Unwind_Resume", RESUME),
], FLAG: [
    (213, "SpecFromIter", COLLECT), (347, "dying_next", 0x390b5b0),
    (374, "_rjem_sdallocx", FREE), (439, "dying_next", 0x390b5b0),
    (523, "binary_search_by", 0x455a070), (604, "FromIterator", 0x3893da0),
    (846, "_rjem_sdallocx", FREE), (933, "_rjem_sdallocx", FREE),
    (1004, "dying_next", 0x390b5b0), (1037, "_rjem_sdallocx", FREE),
    (1114, "dying_next", 0x390b5b0), (1462, "_rjem_sdallocx", FREE),
    (1511, "_Unwind_Resume", RESUME), (1548, "_Unwind_Resume", RESUME),
], COLLECT: [
    (54, "handle_error", 0x64df498), (76, "_rjem_malloc", 0x64df480),
    (279, "dying_next", 0x390b5b0), (397, "dying_next", 0x390b5b0),
    (424, "_rjem_sdallocx", FREE), (488, "dying_next", 0x390b5b0),
    (555, "do_reserve_and_handle", 0x43bd910), (586, "IntoIter", 0x393e2b0),
    (594, "panic_in_cleanup", 0x64df4c0), (614, "IntoIter", 0x393e2b0),
    (622, "panic_in_cleanup", 0x64df4c0), (633, "drop_in_place", 0x3d88ec0),
    (641, "_Unwind_Resume", RESUME), (652, "IntoIter", 0x393e2b0),
    (660, "_Unwind_Resume", RESUME), (666, "panic_in_cleanup", 0x64df4c0),
], NESTED: [
    (46, "handle_error", 0x64df498), (68, "_rjem_malloc", 0x64df480),
    (279, "dying_next", 0x3907410), (526, "dying_next", 0x3907410),
    (577, "entry..Value", 0x38fd330), (588, "dying_next", 0x3907410),
    (655, "do_reserve_and_handle", 0x43bd910), (686, "IntoIter", 0x393bc90),
    (694, "panic_in_cleanup", 0x64df4c0), (714, "IntoIter", 0x393bc90),
    (722, "panic_in_cleanup", 0x64df4c0), (735, "DropGuard", 0x38f5390),
    (743, "panic_in_cleanup", 0x64df4c0), (754, "vec..Vec", 0x3d88a30),
    (767, "IntoIter", 0x393bc90), (775, "_Unwind_Resume", RESUME),
    (781, "panic_in_cleanup", 0x64df4c0),
]}
MODELS = {TIME: "time.rs", FLAG: "flag.rs", NESTED: "nested.rs"}
RANGES = [(TIME, 1543, "L1Map withdrawal time entry with 32-byte vector items"),
          (FLAG, 1552, "L1Map unsigned word and flag entry with 40-byte vector items"),
          (COLLECT, 670, "Vec SpecFromIter of flag-keyed BTreeMap rows during demotion"),
          (NESTED, 785, "Vec SpecFromIter of address and 80-byte value during L1Map demotion")]


def build(d, address, control=False, tests=False):
    d.mkdir()
    (d/"l1_map.rs").write_bytes(BASE.read_bytes())
    (d/"entry.rs").write_bytes((HERE/MODELS[address]).read_bytes())
    if address == NESTED:
        keys = KEYS.read_text()
        (d/"keys.rs").write_text(keys[keys.index("/// Inner"):keys.index("pub enum L1Map")])
    jem = (CLEAN/"cleanup.rs").read_text().split("mod jem {\n")[1].split("\n}\n")[0]
    (d/"jem.rs").write_text(jem+"\n")

    args = v.RUST+["--crate-name=entry", "entry.rs"]
    if control:
        args += ["--cfg", "control"]
    if tests:
        subprocess.run(args+["--test", "-o", "tests"], cwd=d, check=True)
        subprocess.run([d/"tests", "--test-threads=1"], cwd=d, check=True)
    subprocess.run(args+["--crate-type=cdylib", "-Clto=thin", "-Ccodegen-units=16", "-Csave-temps",
                             "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "-o", "libentry.so"],
                   cwd=d, check=True)
    collectors = {}
    entries, helpers = [], {}
    operation = "6insert17" if address == NESTED else "5entry17"
    for path in sorted(d.glob("libentry.entry.*rcgu.o")):
        with path.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                    continue
                name = s.name
                if operation in name and "L1Map" in name:
                    entries.append(c.read_symbol(elf, tab, s))
                if address == NESTED and "SpecFromIter" in name and "vec..Vec" in name:
                    collectors[name] = c.read_symbol(elf, tab, s)
                if not any(role in name for _, role, _ in FIELDS[address]):
                    continue
                if address == FLAG and "SpecFromIter" in name and s["st_size"] == 670:
                    collectors[name] = c.read_symbol(elf, tab, s)
                sec = elf.get_section(s["st_shndx"])
                require(s["st_value"] == 0 and len(sec.data()) == s["st_size"], "symbol extent")
                rel = elf.get_section_by_name(".rela"+sec.name)
                ops = []
                for r in rel.iter_relocations() if rel else []:
                    sym = tab.get_symbol(r["r_info_sym"])
                    dest = sym.name or elf.get_section(sym["st_shndx"]).name
                    ops.append((r["r_offset"], r["r_info_type"], r["r_addend"], dest))
                helpers.setdefault(name, []).append((sec.data(), ops))
    entry, = entries
    if address == NESTED:
        first = entry[2][0]
        require("SpecFromIter" in first[3] and first[1:3] == (4, -4), "insertion collector")
        return collectors[first[3]], {}, entry
    direct = {}
    if not control:
        for (_, _, _, name), (_, role, addr) in zip(entry[2], FIELDS[address], strict=True):
            if addr in (FREE, RESUME):
                continue
            candidates = helpers[name]
            require(all(x == candidates[0] for x in candidates), "duplicate helper")
            val = (name, *candidates[0])
            require(direct.setdefault(addr, val) == val, "repeated symbol")
    collector = collectors[entry[2][0][3]] if address == FLAG and not control else None
    return entry, direct, collector


def frame(im, row, cie, fde, table):
    start = row["start"]
    if start in (COLLECT, NESTED):
        return v.entry_frame(im, row, cie, fde, table, ("ff9b4501", 76, 76))
    n, count, frame_len = row["end"]-start, 51, 84
    require(len(table) == 56 and table[:4] == bytes([255, 255, 1, count]),
            "entry header")
    p = im.offset(row["lsda"])
    require(table == im.blob[p:p+len(table)], "entry LSDA")
    pos, sites = 4, []
    while pos < 4+count:
        site = []
        for _ in range(4):
            value, pos = c.uleb(table, pos, 4+count)
            site.append(value)
        require(site[0]+site[1] <= n and site[2] < n and site[3] == 0, "entry call-site")
        sites.append(site)
    require(pos == 4+count and len(sites) == 9, "entry call table")
    ci, fd = bytearray(cie), bytearray(fde)
    require(len(ci) == 32 and len(fd) == frame_len and ci[19:23] == bytes(4), "entry frame sizes")
    require(fd[8:21] == struct.pack("<IIBi", 0, n, 4, 0), "entry FDE")
    struct.pack_into("<i", ci, 19, 0x64efa28-row["cie"]-19)
    struct.pack_into("<Ii", fd, 4, row["fde"]+4-row["cie"], start-row["fde"]-8)
    struct.pack_into("<i", fd, 17, row["lsda"]-row["fde"]-17)
    require(c.frame(im.blob, im.offset(row["cie"])) == ci, "entry CIE")
    require(c.frame(im.blob, im.offset(row["fde"])) == fd, "entry FDE placement")
    print("CIE FDE LSDA", len(ci), len(fd), len(table), sites, flush=True)
    return dict(row=row, cie=cie.hex(), fde=fde.hex(), placed_cie=ci.hex(), placed_fde=fd.hex(),
                lsda=table.hex(), sites=sites)


def callers(im, rows):
    edges = {}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, end, calls in [
            (0x36cb770, 0x36cba51, [(0x36cb9cb, TIME), (0x36cb9d3, 0x3f16920)]),
            (0x3cdbf10, 0x3cdc4da, [(0x3cdbfbc, NESTED)]),
            (0x446c200, 0x4472001, [(0x446d272, FLAG), (0x446d27f, 0x3f18f90),
                                   (0x446d3c5, FLAG), (0x446d3d7, 0x3f18f90)])]:
        p = im.offset(start)
        require(rows[start]["end"] == end, "caller extent")
        ins = {i.address: i for i in cs.disasm(im.blob[p:p+end-start], start)}
        require(sum(i.size for i in ins.values()) == end-start, "caller decode")
        for site, dest in calls:
            op = ins[site]
            require(op.mnemonic == "call" and op.op_str == hex(dest), "call binding")
            edges[hex(site)] = dict(start=start, end=end, call=op.bytes.hex(), target=dest)
    print("selected callers", edges, flush=True)
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as f:
        elf = c.ELFFile(f)
        rels = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
        require(all(rels[k] == c.RELATIVE[k] for k in [FREE, 0x64efa28, 0x64df480, 0x64df498]), "slots")
        require(rels[0x64df4c0] == 0x1680cab, "panic slot")
        p = im.offset(RESUME)
        stub = im.blob[p:p+6]
        require(stub[:2] == b"\xff\x25" and RESUME+6+struct.unpack_from("<i", stub, 2)[0] == 0x64ee178,
                "resume thunk")
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == 0x64ee178]
        require(r["r_info_type"] == 7 and elf.get_section_by_name(".dynsym").get_symbol(
                r["r_info_sym"]).name == "_Unwind_Resume", "resume")
    return edges


def helper_check(im, rows, direct):
    results = {}
    for addr, (name, body, ops) in direct.items():
        p = im.offset(addr)
        target = im.blob[p:p+rows[addr]["end"]-addr]
        skip = {i for j, *_ in ops for i in range(j, j+4)}
        diff = sum(i not in skip and x != y for i, (x, y) in enumerate(zip(body, target)))
        print("helper", hex(addr), len(body), len(target), "common-prefix differences outside fields", diff, flush=True)
        if addr in (0x4552940, 0x455a070):
            require(not ops and body == target, "raw search")
        results[hex(addr)] = dict(symbol=name, row=rows[addr], source=body.hex(), target=target.hex(),
                                  ops=ops, unequal_common_nonfield=diff)
    return results


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, body = path+"/census.json", path+"/bodies.bin"
    windows = []
    for i, (row, (addr, size, label)) in enumerate(zip(records, RANGES, strict=True)):
        require((row["start"], row["end"]) == (addr, addr+size), "range")
        w = dict(id=WINDOW_PREFIX+format(addr, "x"), target="node115", component="foundation",
                 label=label, start=addr, end=addr+size, target_body_sha256=row["target_body_sha256"],
                 source_kind="Rust L1Map entry with vector value" if addr in (TIME, FLAG) else "sysroot rust-alloc rebuild",
                 source=dict(path=body, offset=row["source_offset"], length=size, encoding="binary",
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE and STT_FUNC with caller xrefs, CFI and LSDA checked",
                 evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        if addr in (COLLECT, NESTED):
            w["dependency"] = "rust-alloc"
        windows.append(w)
    return dict(windows=windows, evidence_sha256={body: bodies_sha, evidence: census_sha})


def main():
    im = c.load_image(expected=c.TARGET)
    print("RE-001 #3906 node115", c.TARGET, "capstone", capstone.__version__, flush=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    for path in [HERE/"time.rs", HERE/"flag.rs", HERE/"nested.rs", KEYS, BASE, CLEAN/"cleanup.rs", PRIOR, v.ring.COMMON]:
        print(path.relative_to(ROOT), c.digest(path.read_bytes()), flush=True)
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    edges = callers(im, rows)
    bodies, records, controls, helpers = bytearray(), [], {}, {}

    def compare(addr, func):
        fields = []
        for (off, role, dest), op in zip(FIELDS[addr], func[2], strict=True):
            require(role in op[3], "role")
            fields.append((off, 9 if dest >= 0x64df480 else 4, -4, op[3], dest))
        record = v.compare_body(im, rows, addr, func, fields, frame)
        require(record["same_shape"] == [hex(addr)], "unique outside fields")
        record["source_offset"] = len(bodies)
        records.append(record)
        bodies.extend(func[1])

    for addr in MODELS:
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            d = Path(tmp)
            first = build(d/"a", addr, tests=True)
            require(first == build(d/"b", addr), "clean rebuild")
            func, direct, collector = first
            compare(addr, func)
            if addr == FLAG:
                require(collector[:3] == direct[COLLECT], "collector binding")
                compare(COLLECT, collector)
            if addr == NESTED:
                helpers[hex(addr)] = helper_check(im, rows, {0x3cdbf10: collector[:3]})
            else:
                helpers[hex(addr)] = helper_check(im, rows, direct)
            ctrl, _, _ = build(d/"control", addr, control=True)
            body = func[1]
            changed = [i for i, (x, y) in enumerate(zip(ctrl[1], body)) if x != y]
            print(hex(addr), "control", len(ctrl[1]), "vs", len(body), len(changed), changed[:12], flush=True)
            if addr == NESTED:
                require(len(ctrl[1]) == 694, "iterator control")
            else:
                require(len(ctrl[1]) == len(body) and len(changed) == (82 if addr == TIME else 45), "control shape")
            controls[hex(addr)] = dict(symbol=ctrl[0], source=ctrl[1].hex(), ops=ctrl[2])
    doc = dict(target_sha256=c.TARGET, records=records, callers=edges, helpers=helpers, controls=controls)
    for path, data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
