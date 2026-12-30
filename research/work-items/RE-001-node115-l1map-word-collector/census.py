"""RE-001 #3906. Unsigned word row collector. MIT."""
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
WINDOW_PREFIX = "node115-foundation-word-collector-"
CLEAN = ROOT/"research/work-items/RE-001-node115-oracle-row-cleanup"
ENTRY = 0x3cc57c0
FREE, RESUME = 0x64df4a0, 0x63f0a50
DRIFT = 0x64e9230
FIELDS = [
    (76, "shrink_to", 0x4563240), (136, "insertion_sort_shift_left", 0x436ca00),
    (334, "FromIterator", 0x387c5a0), (377, "driftsort_main", DRIFT),
    (428, "_rjem_sdallocx", FREE), (436, "_Unwind_Resume", RESUME),
]


def build(d, control=False, tests=False):
    d.mkdir()
    for name in ("main.rs", "rows.rs"):
        (d/name).write_bytes((HERE/name).read_bytes())
    jem = (CLEAN/"cleanup.rs").read_text().split("mod jem {\n")[1].split("\n}\n")[0]
    (d/"jem.rs").write_text(jem+"\n")

    args = v.RUST+["rows.rs", "--cfg", "shared"]
    if tests:
        subprocess.run(args+["--test", "-o", "tests"], cwd=d, check=True)
        subprocess.run([d/"tests", "--test-threads=1"], cwd=d, check=True)
    subprocess.run(args+["--crate-type=rlib", "-Cembed-bitcode=yes", "-o", "librows.rlib"], cwd=d, check=True)
    args = v.RUST+(["--cfg", "direct"] if control else [])
    subprocess.run(args+["--crate-type=cdylib", "-Clto=thin", "-Ccodegen-units=16", "-Csave-temps",
                        "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "--extern", "rows=librows.rlib",
                        "main.rs", "-o", "libmain.so"], cwd=d, check=True)
    entries, helpers = [], {}
    for path in sorted(d.glob("libmain.*rcgu.o")):
        with path.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                    continue
                name = s.name
                if "from_rows17" in name and "Hybrid" in name:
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
            if addr == DRIFT:
                addr = 0x36f0b40
            candidates = helpers[name]
            require(all(x == candidates[0] for x in candidates), "duplicate helper")
            val = (name, *candidates[0])
            require(direct.setdefault(addr, val) == val, "repeated symbol")
    return entry, direct


def frame(im, row, cie, fde, table):
    start, n, count, frame_len = ENTRY, 440, 21, 68
    require(len(table) == 28 and table[:4] == bytes([255, 255, 1, count]),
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
    require(pos == 4+count and len(sites) == 4, "entry call table")
    ci, fd = bytearray(cie), bytearray(fde)
    require(len(ci) == 32 and len(fd) == frame_len and ci[19:23] == bytes(4), "entry frame sizes")
    require(fd[8:21] == struct.pack("<IIBi", 0, n, 4, 0), "entry FDE")
    struct.pack_into("<i", ci, 19, 0x64efa28-row["cie"]-19)
    struct.pack_into("<Ii", fd, 4, row["fde"]+4-row["cie"], start-row["fde"]-8)
    struct.pack_into("<i", fd, 17, row["lsda"]-row["fde"]-17)
    require(c.frame(im.blob, im.offset(row["cie"])) == ci, "entry CIE")
    actual = c.frame(im.blob, im.offset(row["fde"]))
    require(len(actual) == 64 and fd[:4] == struct.pack("<I", 64), "record sizes")
    require(fd[4:] == actual[4:]+bytes(4), "FDE except length and trailing DW_CFA_nop")
    print("CIE FDE compiled/target LSDA", len(ci), len(fd), len(actual), len(table), sites, flush=True)
    return dict(row=row, cie=cie.hex(), fde=fde.hex(), placed_cie=ci.hex(), placed_fde=fd.hex(),
                target_fde=actual.hex(), lsda=table.hex(), sites=sites)


def callers(im, rows):
    edges = {}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    start, end = 0x447ab80, 0x447aded
    p = im.offset(start)
    require(rows[start]["end"] == end, "caller extent")
    ins = {i.address: i for i in cs.disasm(im.blob[p:p+end-start], start)}
    require(sum(i.size for i in ins.values()) == end-start, "caller decode")
    for site, dest in [(0x447abd3, 0x3dc86b0), (0x447abe2, ENTRY)]:
        op = ins[site]
        require(op.mnemonic == "call" and op.op_str == hex(dest), "call binding")
        edges[hex(site)] = dict(start=start, end=end, call=op.bytes.hex(), target=dest)
    print("selected callers", edges, flush=True)
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as f:
        elf = c.ELFFile(f)
        rels = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
        require(all(rels[k] == c.RELATIVE[k] for k in [FREE, 0x64efa28]), "slots")
        require(rels[DRIFT] == 0x36f0b40, "sort slot")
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
        if addr == 0x436ca00:
            require(not ops and body == target, "raw insertion sort")
        results[hex(addr)] = dict(symbol=name, row=rows[addr], source=body.hex(), target=target.hex(),
                                  ops=ops, unequal_common_nonfield=diff)
    return results


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, body = path+"/census.json", path+"/bodies.bin"
    row, = records
    require((row["start"], row["end"]) == (ENTRY, ENTRY+440), "range")
    window = dict(id=WINDOW_PREFIX+format(ENTRY, "x"), target="node115", component="foundation",
                  label="L1Map stable unsigned word collector with last-value deduplication",
                  start=ENTRY, end=ENTRY+440, target_body_sha256=row["target_body_sha256"],
                  source_kind="Rust stable sort, whole-row swap on equal keys and hybrid map construction",
                  source=dict(path=body, offset=0, length=440, encoding="binary",
                              body_sha256=row["source_body_sha256"]),
                  boundary_basis="Complete #115 FDE and STT_FUNC with caller and sort xrefs, CFI checked with four extra object nops, equal LSDA",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, evidence: census_sha})


def main():
    im = c.load_image(expected=c.TARGET)
    print("RE-001 #3906 node115", c.TARGET, "capstone", capstone.__version__, flush=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    for path in [HERE/"main.rs", HERE/"rows.rs", CLEAN/"cleanup.rs", PRIOR, v.ring.COMMON]:
        print(path.relative_to(ROOT), c.digest(path.read_bytes()), flush=True)
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    edges = callers(im, rows)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        first = build(d/"a", tests=True)
        require(first == build(d/"b"), "clean rebuild")
        func, direct = first
        bodies = func[1]
        require(len(bodies) == 440, "symbol size")
        fields = []
        for (off, role, va), op in zip(FIELDS, func[2], strict=True):
            require(role in op[3], "symbol role")
            fields.append((off, 9 if va in (DRIFT, FREE) else 4, -4, op[3], va))
        record = v.compare_body(im, rows, ENTRY, func, fields, frame)
        require(record["same_shape"] == [hex(ENTRY)], "unique outside fields")
        record["source_offset"] = 0
        helpers = helper_check(im, rows, direct)
        ctrl, _ = build(d/"control", control=True)
        print("direct Vec caller", len(ctrl[1]), "vs", len(bodies), flush=True)
        require(len(ctrl[1]) == 443, "caller control")
        control = dict(symbol=ctrl[0], source=ctrl[1].hex(), ops=ctrl[2])
    doc = dict(target_sha256=c.TARGET, records=[record], callers=edges, helpers=helpers, control=control)
    for path, data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
