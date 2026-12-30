"""RE-001 #3906. Reference and duration map entries. MIT."""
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
WINDOW_PREFIX = "node115-foundation-oracle-entries-"
BASE = ROOT/"src/node115-base/src/l1_map.rs"
KEYS = HERE.parent/"RE-007-risk-oracle-tree-search/search.rs"
CLEAN = HERE.parent/"RE-001-node115-oracle-row-cleanup"
DUR, REF = 0x3cc83c0, 0x3cd31a0
FREE, RESUME = 0x64df4a0, 0x63f0a50
FIELDS = {
    DUR: [(196, "SpecFromIter", 0x3dac1e0), (263, "dying_next", 0x39109c0),
          (335, "binary_search_by", 0x45511c0), (416, "FromIterator", 0x387e760),
          (593, "_rjem_sdallocx", FREE), (663, "dying_next", 0x39109c0),
          (736, "search_tree", 0x35bf930), (959, "_Unwind_Resume", RESUME),
          (990, "_Unwind_Resume", RESUME)],
    REF: [(164, "SpecFromIter", 0x3ddb3a0), (188, "BTreeMap", 0x39371d0),
          (237, "binary_search_by", 0x4558710), (310, "FromIterator", 0x38933f0),
          (326, "BTreeMap", 0x39371d0), (513, "ReferenceOracleKey", 0x4532720),
          (524, "ReferenceOracleKey", 0x4532720), (556, "_rjem_sdallocx", FREE),
          (619, "search_tree", 0x35bf030), (829, "ReferenceOracleKey", 0x4532720),
          (860, "_rjem_sdallocx", FREE), (868, "panic_in_cleanup", 0x64df4c0),
          (909, "_Unwind_Resume", RESUME), (936, "_Unwind_Resume", RESUME)],
}


def source(d, early):
    src = BASE.read_text(encoding="utf-8")
    if early:
        changes = [
            ("self.demote_if_small(Self::ENTRY_LIMIT / 2);",
             "let vacant; self.demote_if_small(Self::ENTRY_LIMIT / 2);"),
            ("Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),",
             "Err(idx) => { vacant = VacantEntry::Small { map: rows, idx, key }; Entry::Vacant(vacant) },")]
        for old, new in changes:
            require(src.count(old) == 1, "map source")
            src = src.replace(old, new)
    (d/"l1_map.rs").write_text(src, encoding="utf-8")
    (d/"keys.rs").write_bytes(KEYS.read_bytes())
    (d/"entry.rs").write_bytes((HERE/"entry.rs").read_bytes())
    jem = (CLEAN/"cleanup.rs").read_text(encoding="utf-8").split("mod jem {\n")[1].split("\n}\n")[0]
    (d/"jem.rs").write_text(jem+"\n", encoding="utf-8")


def build(d, a, early=True, tests=False):
    d.mkdir()
    source(d, early)
    args = v.RUST+["--crate-name=entry", "entry.rs"]
    if a == DUR:
        args += ["--cfg", "duration"]
    if tests:
        subprocess.run(args+["--test", "-o", "tests"], cwd=d, check=True)
        subprocess.run([d/"tests", "--test-threads=1"], cwd=d, check=True)
    opts = [] if a == DUR else ["-Cllvm-args=-import-instr-limit=45"]
    subprocess.run(args+opts+["--crate-type=cdylib", "-Clto=thin", "-Ccodegen-units=16", "-Csave-temps",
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
                if not any(role in name for _, role, _ in FIELDS[a]):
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
    if early:
        for (_, _, _, name), (_, role, addr) in zip(entry[2], FIELDS[a], strict=True):
            if addr in (FREE, RESUME, 0x64df4c0):
                continue
            candidates = helpers[name]
            require(all(x == candidates[0] for x in candidates), "duplicate helper")
            val = (name, *candidates[0])
            require(direct.setdefault(addr, val) == val, "repeated symbol")
    return entry, direct


# Cross-crate control after RE-008-node115-lifecycle-btreemap-from-vecdeque.
PROMOTION = {
    DUR: (0x387e760, [
        (45, "SpecFromIter", 0x3dcbe40), (100, "_rjem_malloc", 0x64df480),
        (214, "bulk_push", 0x353a200), (279, "_rjem_sdallocx", FREE),
        (324, "insertion_sort_shift_left", 0x4370010), (345, "handle_alloc_error", 0x64df490),
        (364, "driftsort_main", 0x64e9240), (406, "_rjem_sdallocx", FREE),
        (414, "_Unwind_Resume", RESUME)]),
    REF: (0x38933f0, [
        (45, "SpecFromIter", 0x3dcfb50), (110, "_rjem_malloc", 0x64df480),
        (237, "bulk_push", 0x3565200), (281, "4drop", 0x3da7270),
        (312, "_rjem_sdallocx", FREE), (351, "insertion_sort_shift_left", 0x43716a0),
        (372, "handle_alloc_error", 0x64df490), (385, "driftsort_main", 0x64e9010),
        (403, "drop_in_place", 0x38f4070), (411, "panic_in_cleanup", 0x64df4c0),
        (445, "_rjem_sdallocx", FREE), (453, "_Unwind_Resume", RESUME),
        (466, "drop_in_place", 0x38f4070), (474, "_Unwind_Resume", RESUME),
        (480, "panic_in_cleanup", 0x64df4c0)])}


def shared(d, a):
    d.mkdir()
    source(d, True)
    src = (d/"entry.rs").read_text(encoding="utf-8")
    header, rest = src.split("mod keys;", 1)
    models, driver = rest.split("#[unsafe(no_mangle)]", 1)
    models = models.replace("mod l1_map;", "pub mod l1_map;").replace("use keys::", "pub use keys::")
    models = models.replace("use l1_map::{Entry, L1Map};", "#[cfg(not(duration))]\nuse l1_map::L1Map;")
    (d/"bridge.rs").write_text("#![allow(dead_code)]\npub mod keys;"+models+"""
#[inline(never)]
pub fn up(q: std::collections::VecDeque<(Key, Value)>) -> std::collections::BTreeMap<Key, Value> {
    q.into_iter().collect()
}
""", encoding="utf-8")
    (d/"entry.rs").write_text(header+"use bridge::{Key, Value, l1_map::{Entry, L1Map}};\n"
                              "#[unsafe(no_mangle)]"+driver.split("#[cfg(test)]", 1)[0], encoding="utf-8")
    args = v.RUST+(["--cfg", "duration"] if a == DUR else [])
    subprocess.run(args+["--crate-type=rlib", "bridge.rs", "-o", "libbridge.rlib"], cwd=d, check=True)
    opts = [] if a == DUR else ["-Cllvm-args=-import-instr-limit=45"]
    subprocess.run(args+opts+["--crate-type=cdylib", "-Clto=thin", "-Ccodegen-units=16", "-Csave-temps",
                             "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "--extern", "bridge=libbridge.rlib",
                             "entry.rs", "-o", "libentry.so"], cwd=d, check=True)
    entries, trees = [], []
    for path in sorted(d.glob("libentry.entry.*rcgu.o")):
        with path.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for s in tab.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                    continue
                if "5entry17" in s.name and "L1Map" in s.name:
                    entries.append(c.read_symbol(elf, tab, s))
                if "FromIterator" in s.name and "BTreeMap" in s.name:
                    trees.append(c.read_symbol(elf, tab, s))
    entry, = entries
    tree, = trees
    require(any(op[3] == tree[0] for op in entry[2]), "shared tree reference")
    return entry, tree


def promotion(im, rows, a, d, entry, local):
    new, tree = shared(d/"shared-a", a)
    require((new, tree) == shared(d/"shared-b", a), "shared rebuild")
    require(new[1] == entry[1] and [op[:3] for op in new[2]] == [op[:3] for op in entry[2]], "entry text")
    addr, expected = PROMOTION[a]
    old_call, = [op for op in local[addr][2] if "driftsort_main" in op[3]]
    require(old_call[1] == 4 and old_call[0]+1 == next(i for i, n, _ in expected if n == "driftsort_main"),
            "local sort call")
    fields = []
    slots = {0x64df480, 0x64df490, FREE, 0x64df4c0, 0x64e9010, 0x64e9240}
    for (off, name, dest), op in zip(expected, tree[2], strict=True):
        require(name in op[3] and (dest in slots or dest == RESUME or dest in rows), "promote target")
        fields.append((off, 9 if dest in slots else 4, -4, op[3], dest))
    rec = v.compare_body(im, rows, addr, tree, fields, frame)
    rec.update(source=tree[1].hex(), caller=new[0], caller_ops=new[2], old_call=old_call)
    return rec


def frame(im, row, cie, fde, table):
    if row["start"] == 0x38933f0:
        return v.entry_frame(im, row, cie, fde, table, ("ff9b3901", 64, 68))
    if row["start"] == REF:
        return v.entry_frame(im, row, cie, fde, table, ("ff9b3901", 64, 84))
    start = row["start"]
    n, count, frame_len = {DUR: (994, 29, 84), 0x387e760: (418, 28, 68)}[start]
    require(len(table) == (36 if start == DUR else 32) and table[:4] == bytes([255, 255, 1, count]),
            "duration header")
    p = im.offset(row["lsda"])
    require(table == im.blob[p:p+len(table)], "duration LSDA")
    pos, sites = 4, []
    while pos < 4+count:
        site = []
        for _ in range(4):
            value, pos = c.uleb(table, pos, 4+count)
            site.append(value)
        require(site[0]+site[1] <= n and site[2] < n and site[3] == 0, "duration call-site")
        sites.append(site)
    require(pos == 4+count and len(sites) == 5, "duration call table")
    ci, fd = bytearray(cie), bytearray(fde)
    require(len(ci) == 32 and len(fd) == frame_len and ci[19:23] == bytes(4), "duration frame sizes")
    require(fd[8:21] == struct.pack("<IIBi", 0, n, 4, 0), "duration FDE")
    struct.pack_into("<i", ci, 19, 0x64efa28-row["cie"]-19)
    struct.pack_into("<Ii", fd, 4, row["fde"]+4-row["cie"], start-row["fde"]-8)
    struct.pack_into("<i", fd, 17, row["lsda"]-row["fde"]-17)
    require(c.frame(im.blob, im.offset(row["cie"])) == ci, "duration CIE")
    require(c.frame(im.blob, im.offset(row["fde"])) == fd, "duration FDE placement")
    print("CIE FDE LSDA", len(ci), len(fd), len(table), sites)
    return dict(row=row, cie=cie.hex(), fde=fde.hex(), placed_cie=ci.hex(), placed_fde=fd.hex(),
                lsda=table.hex(), sites=sites)


def callers(im, rows):
    edges = {}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, end, site, callee in [
            (0x366f900, 0x366fbe4, 0x366fb10, DUR),
            (0x433d930, 0x433da51, 0x433d961, DUR),
            (0x38ba5d0, 0x38bb164, 0x38bacbc, DUR),
            (0x366f430, 0x366f8ff, 0x366f7e0, REF)]:
        p = im.offset(start)
        require(rows[start]["end"] == end, "caller extent")
        ins = {i.address: i for i in cs.disasm(im.blob[p:p+end-start], start)}
        require(sum(i.size for i in ins.values()) == end-start, "caller decode")
        op = ins[site]
        require(op.mnemonic == "call" and op.op_str == hex(callee), "call binding")
        edges[hex(site)] = dict(start=start, end=end, call=op.bytes.hex(), target=callee)
    print("selected callers", edges)
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as f:
        elf = c.ELFFile(f)
        rels = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
        require(rels[0x64e9240] == 0x36f0d60 and rels[0x64e9010] == 0x36e49f0, "sort slots")
        require(all(rels[k] == c.RELATIVE[k] for k in [FREE, 0x64df480, 0x64df490, 0x64df4c0, 0x64efa28]), "slots")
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
        print("helper", hex(addr), len(body), len(target), "common-prefix differences outside fields", diff)
        if addr in (0x45511c0, 0x35bf930, 0x4558710, 0x35bf030):
            require(not ops and body == target, "raw search")
        if addr in (0x4532720, 0x3dac1e0):
            require(not diff and len(body) == len(target), "helper shape")
        if addr == 0x4532720:
            require(body == (CLEAN/"bodies.bin").read_bytes(), "same cleanup")
            linked = bytearray(body)
            for (off, kind, add, sym), (i, _, _, role, dest) in zip(ops, CLEAN_FIELDS, strict=True):
                require((off, kind, add) == (i, 9 if dest >= FREE else 4, -4) and role in sym, "cleanup call")
                struct.pack_into("<i", linked, off, dest+add-addr-off)
            require(linked == target, "placed cleanup")
        results[hex(addr)] = dict(symbol=name, row=rows[addr], source=body.hex(), target=target.hex(),
                                  ops=ops, unequal_common_nonfield=diff)
    return results


CLEAN_FIELDS = [(194, 9, -4, "_rjem_sdallocx", FREE), (231, 4, -4, "dying_next", 0x3904b80),
                (285, 4, -4, "ReferenceOracleKey", 0x4531d90), (298, 4, -4, "_Unwind_Resume", RESUME),
                (304, 9, -4, "panic_in_cleanup", 0x64df4c0)]


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, body = path+"/census.json", path+"/bodies.bin"
    windows = []
    for i, (row, addr, size, role) in enumerate(zip(records, (DUR, REF), (994, 940),
            ("duration, 48-byte row", "nested reference map, 72-byte row"), strict=True)):
        require((row["start"], row["end"]) == (addr, addr+size), "range")
        windows.append(dict(id=WINDOW_PREFIX+format(addr, "x"), target="node115", component="foundation",
                  label="L1Map entry for oracle key, "+role,
                  start=addr, end=addr+size, target_body_sha256=row["target_body_sha256"],
                  source_kind="Rust L1Map entry with early vacant binding and tagged oracle key",
                  source=dict(path=body, offset=row["source_offset"], length=size, encoding="binary",
                              body_sha256=row["source_body_sha256"]),
                  boundary_basis="Complete #115 FDE and STT_FUNC with entry and search xrefs, CFI and LSDA checked",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={body: bodies_sha, evidence: census_sha})


def main():
    im = c.load_image(expected=c.TARGET)
    print("RE-001 #3906 node115", c.TARGET, "capstone", capstone.__version__)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    for path in [HERE/"entry.rs", BASE, KEYS, CLEAN/"cleanup.rs", PRIOR, v.ring.COMMON]:
        print(path.relative_to(ROOT), c.digest(path.read_bytes()))
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    edges = callers(im, rows)
    records, helpers, controls = [], {}, {}
    promotions = {}
    bodies = bytearray()
    for a, n, alt in [(DUR, 994, 978), (REF, 940, 925)]:
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            d = Path(tmp)
            first = build(d/"a", a, tests=True)
            require(first == build(d/"b", a), "clean rebuild")
            func, direct = first
            require(len(func[1]) == n, "symbol size")
            fields = [(o, 9 if va >= FREE else 4, -4, name, va) for o, name, va in FIELDS[a]]
            record = v.compare_body(im, rows, a, func, fields, frame)
            require(record["same_shape"] == [hex(a)], "unique outside fields")
            record["source_offset"] = len(bodies)
            records.append(record)
            bodies.extend(func[1])
            helpers[hex(a)] = helper_check(im, rows, direct)
            promotions[hex(a)] = promotion(im, rows, a, d, func, direct)
            ctrl, _ = build(d/"control", a, early=False)
            print("inline construction", hex(a), len(ctrl[1]), "vs", n)
            require(len(ctrl[1]) == alt, "binding control")
            controls[hex(a)] = dict(symbol=ctrl[0], source=ctrl[1].hex(), ops=ctrl[2])
    doc = dict(target_sha256=c.TARGET, records=records, callers=edges, helpers=helpers, controls=controls,
               promotion_controls=promotions)
    for path, data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
