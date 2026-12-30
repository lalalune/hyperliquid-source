"""RE-001 #3906. Sub-deployer action entry. MIT."""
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
WINDOW_PREFIX = "node115-foundation-subdeployer-entry-"
BASE = ROOT/"src/node115-base/src/l1_map.rs"
KEYS = ROOT/"research/work-items/RE-001-i3920-hip3-check-and-subdeployers/subdeployers.rs"
CLEAN = ROOT/"research/work-items/RE-001-node115-oracle-row-cleanup"
ENTRY = 0x3cc80a0
FREE, RESUME = 0x64df4a0, 0x63f0a50
FIELDS = [
    (183, "SpecFromIter", 0x3dd7cd0), (235, "IntoIter", 0x393fa50),
    (286, "binary_search_by", 0x4552d70), (367, "FromIterator", 0x3892680),
    (481, "VecDeque", 0x4590c70), (505, "_rjem_sdallocx", FREE),
    (556, "IntoIter", 0x393fa50), (616, "search_tree", 0x35bf6c0),
    (736, "_rjem_sdallocx", FREE), (767, "_Unwind_Resume", RESUME),
    (794, "_Unwind_Resume", RESUME),
]


def build(d, control=False, tests=False):
    d.mkdir()
    (d/"l1_map.rs").write_bytes(BASE.read_bytes())
    src = KEYS.read_text()
    (d/"keys.rs").write_text(src[src.index("/// Inner"):src.index("pub enum L1Map")])
    (d/"entry.rs").write_bytes((HERE/"entry.rs").read_bytes())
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
    entries, helpers = [], {}
    for path in sorted(d.glob("libentry.entry.*rcgu.o")):
        with path.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                    continue
                name = s.name
                if "5entry17" in name and "L1Map" in name:
                    entries.append(c.read_symbol(elf, tab, s))
                if not any(role in name for _, role, _ in FIELDS):
                    continue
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
    direct = {}
    if not control:
        for (_, _, _, name), (_, role, addr) in zip(entry[2], FIELDS, strict=True):
            if addr in (FREE, RESUME):
                continue
            candidates = helpers[name]
            require(all(x == candidates[0] for x in candidates), "duplicate helper")
            val = (name, *candidates[0])
            require(direct.setdefault(addr, val) == val, "repeated symbol")
    return entry, direct


def frame(im, row, cie, fde, table):
    start, n, count, frame_len = ENTRY, 798, 35, 84
    require(len(table) == 40 and table[:4] == bytes([255, 255, 1, count]),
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
    require(pos == 4+count and len(sites) == 6, "entry call table")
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
    for start, end, site in [
            (0x4469de0, 0x446a859, 0x446a471),
            (0x469e2e0, 0x469eb74, 0x469e674),
            (0x469e2e0, 0x469eb74, 0x469e76e)]:
        p = im.offset(start)
        require(rows[start]["end"] == end, "caller extent")
        ins = {i.address: i for i in cs.disasm(im.blob[p:p+end-start], start)}
        require(sum(i.size for i in ins.values()) == end-start, "caller decode")
        op = ins[site]
        require(op.mnemonic == "call" and op.op_str == hex(ENTRY), "call binding")
        edges[hex(site)] = dict(start=start, end=end, call=op.bytes.hex(), target=ENTRY)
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


COLLECT = [
    (65, "handle_error", 0x64df498), (87, "_rjem_malloc", 0x64df480),
    (295, "dying_next", 0x3904070), (392, "IntoIter", 0x393fa50),
    (450, "do_reserve_and_handle", 0x43bd910), (481, "IntoIter", 0x393fa50),
    (489, "panic_in_cleanup", 0x64df4c0), (512, "IntoIter", 0x393fa50),
    (520, "Hip3DeployActionVariant", 0x3d876a0), (528, "panic_in_cleanup", 0x64df4c0),
    (539, "IntoIter", 0x393fa50), (547, "_Unwind_Resume", RESUME),
    (553, "panic_in_cleanup", 0x64df4c0),
]


def helper_check(im, rows, direct):
    results = {}
    for addr, (name, body, ops) in direct.items():
        p = im.offset(addr)
        target = im.blob[p:p+rows[addr]["end"]-addr]
        skip = {i for j, *_ in ops for i in range(j, j+4)}
        diff = sum(i not in skip and x != y for i, (x, y) in enumerate(zip(body, target)))
        print("helper", hex(addr), len(body), len(target), "common-prefix differences outside fields", diff, flush=True)
        if addr in (0x4552d70, 0x35bf6c0):
            require(not ops and body == target, "raw search")
        results[hex(addr)] = dict(symbol=name, row=rows[addr], source=body.hex(), target=target.hex(),
                                  ops=ops, unequal_common_nonfield=diff)
        if addr == 0x3dd7cd0:
            linked = bytearray(body)
            for (i, kind, add, ref), (off, role, dest) in zip(ops, COLLECT, strict=True):
                require((i, kind, add) == (off, 9 if dest >= 0x64df480 else 4, -4), "collector operand")
                require(role in ref and linked[i:i+4] == bytes(4), "collector symbol")
                struct.pack_into("<i", linked, i, dest+add-addr-i)
            require(linked == target, "collector placement")
            results[hex(addr)]["bindings"] = COLLECT
    return results


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, body = path+"/census.json", path+"/bodies.bin"
    row, = records
    require((row["start"], row["end"]) == (ENTRY, ENTRY+798), "range")
    window = dict(id=WINDOW_PREFIX+format(ENTRY, "x"), target="node115", component="foundation",
                  label="L1Map entry for sub-deployer action and address set",
                  start=ENTRY, end=ENTRY+798, target_body_sha256=row["target_body_sha256"],
                  source_kind="Rust L1Map entry with nested action and BTreeSet of 20-byte addresses",
                  source=dict(path=body, offset=0, length=798, encoding="binary",
                              body_sha256=row["source_body_sha256"]),
                  boundary_basis="Complete #115 FDE and STT_FUNC with entry and search xrefs, CFI and LSDA checked",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, evidence: census_sha})


def main():
    im = c.load_image(expected=c.TARGET)
    print("RE-001 #3906 node115", c.TARGET, "capstone", capstone.__version__, flush=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    for path in [HERE/"entry.rs", BASE, KEYS, CLEAN/"cleanup.rs", PRIOR, v.ring.COMMON]:
        print(path.relative_to(ROOT), c.digest(path.read_bytes()), flush=True)
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    edges = callers(im, rows)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        first = build(d/"a", tests=True)
        require(first == build(d/"b"), "clean rebuild")
        func, direct = first
        bodies = func[1]
        require(len(bodies) == 798, "symbol size")
        fields = [(o, 9 if va == FREE else 4, -4, name, va) for o, name, va in FIELDS]
        record = v.compare_body(im, rows, ENTRY, func, fields, frame)
        require(record["same_shape"] == [hex(ENTRY)], "unique outside fields")
        record["source_offset"] = 0
        helpers = helper_check(im, rows, direct)
        ctrl, _ = build(d/"control", control=True)
        print("without address iterator", len(ctrl[1]), "vs", len(bodies), flush=True)
        require(len(ctrl[1]) == 645, "iterator control")
        control = dict(symbol=ctrl[0], source=ctrl[1].hex(), ops=ctrl[2])
    doc = dict(target_sha256=c.TARGET, records=[record], callers=edges, helpers=helpers, control=control)
    for path, data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
