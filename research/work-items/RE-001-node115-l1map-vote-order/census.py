"""RE-001 #3906. Typed validator vote order inside L1Map::entry. MIT."""
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ORDER = HERE.parent / "RE-001-node115-alt-vote-ordering"
SEARCH_PACKET = HERE.parent / "RE-001-node115-l1map-action-search"
spec = importlib.util.spec_from_file_location("ring", SEARCH_PACKET / "census.py")
ring = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ring)
c, require, CMP, SEARCH = ring.c, ring.require, ring.CMP, ring.SEARCH
WINDOW_PREFIX = "node115-foundation-validator-vote-order-"
JT = 0x7d3764
MEM = 0x64dfb50
HELPERS = {
    0x4505080: ("TemplateInstance", [716]),
    0x3d1af20: ("l1_map..L1Map", [943, 2196]),
    0x457d640: ("action..Template$u20$", [1059, 2090, 2163]),
    0x458b180: ("OutcomeArgs", [1566]),
    0x4545280: ("chaining_impl", [2250]),
    0x38ff720: ("Iterator6cmp_by", [2402]),
}
MEM_FIELDS = (131, 216, 264, 302, 458, 535, 574, 613, 760, 907, 1131, 1186,
              1241, 1292, 1351, 1408, 1638, 1689, 1748, 1799, 1877, 2044,
              2438, 2489, 2558)
RUST = ["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
        "-Copt-level=3", "-Coverflow-checks=yes"]


def build(d, reverse=False, test=False, single=False):
    subprocess.run(RUST + ["--crate-name=base_types", "--crate-type=rlib",
                   ORDER/"base-types/src/lib.rs", "-o", "libbase_types.rlib"], cwd=d, check=True)
    args = RUST + ["--extern", "base_types=libbase_types.rlib", "--crate-name=entry", HERE/"entry.rs"]
    if reverse:
        args += ["--cfg", "reverse_key"]
    if single:
        args += ["--cfg", "single_user"]
    if test:
        subprocess.run(args + ["--test", "-o", "cases"], cwd=d, check=True)
        subprocess.run([d/"cases", "--test-threads=1"], cwd=d, check=True)
    subprocess.run(args + ["--crate-type=cdylib", "-Clto=thin", "-Csave-temps",
                   "-Ccodegen-units=16", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "-o", "libentry.so"], cwd=d, check=True)
    sources, roots, sizes = {}, [], {}
    for obj in sorted(d.glob("libentry.entry.*rcgu.o")):
        with obj.open("rb") as f:
            elf = c.ELFFile(f)
            tab = elf.get_section_by_name(".symtab")
            for sym in tab.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                name = sym.name
                sizes.setdefault(name, set()).add(sym["st_size"])
                if "binary_search_by" in name:
                    search = c.read_symbol(elf, tab, sym)
                    ref, = {op[3] for op in search[2]}
                    require("5entry28_" in ref and "closure" in ref, "expected entry closure")
                    cmp, = tab.get_symbol_by_name(ref)
                    order = c.read_symbol(elf, tab, cmp)
                    data = ".rodata." + ref
                    jt = elf.get_section_by_name(data).data()
                    rels = []
                    for r in elf.get_section_by_name(".rela"+data).iter_relocations():
                        target = tab.get_symbol(r["r_info_sym"])
                        require(target["st_shndx"] == cmp["st_shndx"] and not target["st_value"], "table owner")
                        rels.append((r["r_offset"], r["r_info_type"], r["r_addend"]))
                    roots.append((search, order, jt, rels))
                if name == "lookup" or ("IntoIter" in name and "4drop17" in name and sym["st_size"] == 166) or any(k in name for k in ("3cmp17", "cmp_by17", "chaining_impl17", "5entry17")):
                    sources.setdefault(name, []).append(c.read_symbol(elf, tab, sym))
    root, = roots
    search, order, jt, rels = root
    if reverse:
        return search, order
    entry, = [v for group in sources.values() for v in group
              if any(op[3] == search[0] for op in v[2])]
    if single:
        return entry
    direct = {}
    for a, (role, offsets) in HELPERS.items():
        ref, = {s for i, _, _, s in order[2] if i in offsets}
        require(role in ref, "helper name")
        group = sources[ref]
        require(len({(v[1], tuple(v[2])) for v in group}) == 1, "ambiguous helper")
        direct[a] = group[0]
    lengths = {}
    for off, kind, _, name in entry[2]:
        if kind == 4 and name != "_Unwind_Resume":
            length, = sizes[name]
            lengths[off] = length
    iterator, = sources[dict((o, n) for o, _, _, n in entry[2])[331]]
    return root, entry, direct, lengths, iterator


def tables(im, order, data, rels):
    require(data == bytes(80) and len(rels) == 20, "table size")
    ins = {i.address for i in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(order[1], CMP)}
    linked = bytearray(data)
    targets = []
    for j, (off, kind, add) in enumerate(rels):
        require((off, kind) == (4*j, 2), "table PC32")
        rel = CMP + add - (JT + off)
        dest = (JT if j < 7 else JT+28) + rel
        require(dest in ins, "table instruction boundary")
        targets.append(hex(dest))
        struct.pack_into("<i", linked, off, rel)
    p = im.offset(JT)
    require(im.blob[p:p+80] == linked, "switch contents")
    require(all(im.blob[p:p+i]+bytes([im.blob[p+i]^1])+im.blob[p+i+1:p+80] != linked
                for i in range(80)), "table controls")
    print("switches", targets[:7], targets[7:], flush=True)
    return dict(base=JT, unplaced=data.hex(), relocs=rels, placed=linked.hex(), destinations=targets)


ENTRY = 0x3cc87b0


def entry_fields(entry, lengths, search, im, rows):
    # Exact destination constraints, including the two distinct drop copies.
    op = {o: s for o, _, _, s in entry[2]}
    require(op[54] == search[0], "entry search symbol")
    require(op[260] == op[787] != op[808] == op[472] and op[408] == op[452], "CGU binding")
    fields = [(54, 4, -4, search[0], SEARCH),
              (123, 4, -4, "9from_iter", 0x388c780),
              (273, 4, -4, "vec_deque..VecDeque", 0x458d960),
              (331, 4, -4, "btree..map..IntoIter", 0x393e830),
              (816, 4, -4, "_Unwind_Resume", 0x63f0a50)]
    for role, dest, offs in [("ValidatorL1VoteAction$GT$", 0x3d111d0, (260, 787)),
                             ("ValidatorL1VoteAction$GT$", 0x38fce20, (472, 808)),
                             ("14find_key_index", 0x35bfc20, (408, 452))]:
        fields += [(i, 4, -4, role, dest) for i in offs]
    for role, dest, offs in [("_rjem_sdallocx", 0x64df4a0, (300, 749)),
                             ("memcpy", 0x64df508, (382, 547, 651)),
                             ("panic_in_cleanup", 0x64df4c0, (795, 822))]:
        fields += [(i, 9, -4, role, dest) for i in offs]
    for off, _, _, _, addr in fields:
        if off in lengths:
            print("edge", off, hex(addr), lengths[off], "target", rows[addr]["end"]-addr, flush=True)
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as f:
        elf = c.ELFFile(f)
        expected = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64efa28: 0x5cad7b0}
        rels = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8 and r["r_offset"] in expected}
        require(rels == expected, "free, cleanup and personality")
        p = im.offset(0x63f0a50)
        require(im.blob[p:p+2] == b"\xff\x25" and
                struct.unpack_from("<i", im.blob, p+2)[0]+0x63f0a56 == 0x64ee178, "resume PLT")
        rel, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
                if r["r_offset"] == 0x64ee178]
        require(rel["r_info_type"] == 7 and elf.get_section_by_name(".dynsym").get_symbol(
                rel["r_info_sym"]).name == "_Unwind_Resume", "resume import")
    return sorted(fields)


def entry_frame(im, row, cie, fde, table, layout=None):
    size = row["end"] - row["start"]
    table_header, table_len, frame_len = layout or {826: ("ff9b4501", 76, 84), 166: ("ff9b2501", 44, 56)}[size]
    require(len(cie) == 32 and cie[19:23] == bytes(4), "CIE")
    require(fde[8:21] == struct.pack("<IIBi", 0, size, 4, 0), "FDE")
    require(table[:4].hex() == table_header and len(table) == table_len, "LSDA header")
    p = im.offset(row["lsda"])
    require(table == im.blob[p:p+len(table)], "LSDA bytes")
    count, pos = c.uleb(table, 4, len(table))
    end, sites = pos+count, []
    while pos < end:
        site = []
        for _ in range(4):
            value, pos = c.uleb(table, pos, end)
            site.append(value)
        require(site[0]+site[1] <= size and site[2] < size, "landing pad")
        sites.append(site)
    require(pos == end, "call-site table")
    ci, fd = bytearray(cie), bytearray(fde)
    struct.pack_into("<i", ci, 19, 0x64efa28-row["cie"]-19)
    struct.pack_into("<Ii", fd, 4, row["fde"]+4-row["cie"], row["start"]-row["fde"]-8)
    struct.pack_into("<i", fd, 17, row["lsda"]-row["fde"]-17)
    target = c.frame(im.blob, im.offset(row["fde"]))
    require(c.frame(im.blob, im.offset(row["cie"])) == ci, "CIE placement")
    require(len(fd) in (frame_len, frame_len+4) and len(target) == frame_len and fd[4:frame_len] == target[4:] and
            not any(fd[frame_len:]), "FDE placement and DW_CFA_nop padding")
    print("CIE FDE target-FDE LSDA", len(ci), len(fd), len(target), len(table), sites, flush=True)
    return dict(row=row, cie=cie.hex(), fde=fde.hex(), placed_cie=ci.hex(), placed_fde=fd.hex(),
                target_fde=target.hex(), lsda=table.hex(), sites=sites)


def check_order(im, rows, order):
    name, body, ops, cie, fde, lsda = order
    row = rows[CMP]
    require(row["end"] == CMP+2603 and len(body) == 2603 and not lsda, "closure extent")
    tab = ".rodata."+name
    fields = [(80, 2, -4, tab, JT), (389, 2, 24, tab, JT)]
    fields += [(o, 9, -4, "memcmp", MEM) for o in MEM_FIELDS]
    fields += [(i, 4, -4, role, a) for a, (role, offs) in HELPERS.items() for i in offs]
    fields.sort()
    return compare_body(im, rows, CMP, order, fields, c.unwind)


def compare_body(im, rows, address, func, fields, unwind):
    name, body, ops, cie, fde, lsda = func
    row = rows[address]
    require(row["end"] == address+len(body) and len(ops) == len(fields), "range or fields")
    pos = im.offset(address)
    target = im.blob[pos:pos+len(body)]

    def valid(blob, operands):
        linked = bytearray(body)
        for (o, k, add, ref), (i, kind, expected, role, addr) in zip(operands, fields, strict=True):
            if (o, k, add) != (i, kind, expected) or body[i:i+4] != bytes(4):
                return False
            if not (role in ref if k == 4 or role == "panic_in_cleanup" else role == ref):
                return False
            struct.pack_into("<i", linked, i, addr + add - address - i)
        return linked == blob

    require(valid(target, ops), "code placement")
    for blob in (target[:-1], target+b"x", im.blob[pos+1:pos+1+len(body)]):
        require(not valid(blob, ops), "range control")
    for i in range(len(body)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not valid(bad, ops), "single-byte control")
    for j, (o, k, add, ref) in enumerate(ops):
        for bad in [(o, k, add, "wrong"), (o, k, add+1, ref), (o, k^1, add, ref)]:
            require(not valid(target, ops[:j]+[bad]+ops[j+1:]), "operand control")
    masks = [dict(offset=o, width=4, kind=k, addend=add) for o, k, add, _ in ops]
    stats = c.compare(body, target, masks)
    skip = {j for i, *_ in ops for j in range(i, i+4)}
    matches = []
    for a, r in rows.items():
        if r["end"]-a == len(body):
            p = im.offset(a)
            if all(i in skip or im.blob[p+i] == b for i, b in enumerate(body)):
                matches.append(hex(a))
    if address in (CMP, ENTRY):
        require(matches == [hex(address)], "unique match")
    print(hex(address), stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"], "same outside fields", matches, flush=True)
    return dict(start=address, end=row["end"], symbol=name, source_body_sha256=c.digest(body),
                target_body_sha256=c.digest(target), target_hex=target.hex(), relocations=masks,
                operands=ops, fields=fields, comparison=stats, same_shape=matches,
                frames=unwind(im, row, cie, fde, lsda))


def compare_links(im, rows, search, order, direct):
    # Explicitly bind all five calls to this build's closure, not the layout-only probe.
    require({r[3] for r in search[2]} == {order[0]}, "closure binding")
    require(search[1] == (SEARCH_PACKET/"bodies.bin").read_bytes(), "layout probe text")
    c.FIELDS[SEARCH] = [(i, 4, order[0], CMP) for i in (67, 202, 238, 347, 384)]
    for a, offs in [(0x4505080, [39]), (0x457d640, [39, 169, 223, 280, 340, 403]),
                    (0x458b180, [60, 123, 178, 223]), (0x4545280, [48])]:
        c.FIELDS[a] = [(i, 9, "memcmp", MEM) for i in offs]
    for a, off in [(0x4505080, 90), (0x4545280, 71)]:
        c.FIELDS[a].append((off, 4, direct[0x3d1af20][0], 0x3d1af20))
    c.FIELDS[0x457d640].append((454, 4, "l1_map..L1Map", 0x3d1b7a0))
    require(0x3d1b7a0 in rows, "template hint ordering")
    controls, unresolved = [], []
    for a, func in [(SEARCH, search), *direct.items()]:
        if a in (0x3d1af20, 0x38ff720):
            size = rows[a]["end"] - a
            require(size != len(func[1]), "revisit open helper")
            print("open", hex(a), len(func[1]), "target", size, flush=True)
            p = im.offset(a)
            unresolved.append(dict(fde=rows[a], symbol=func[0], source_length=len(func[1]),
                                   source_sha256=c.digest(func[1]), target_sha256=c.digest(im.blob[p:p+size]),
                                   operands=func[2]))
        else:
            controls.append(c.check(im, rows, a, func))
    return dict(verified=controls, open=unresolved)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, body = path+"/census.json", path+"/bodies.bin"
    windows = []
    for i, (row, addr, size, role) in enumerate(zip(records, (CMP, ENTRY), (2603, 826),
            ("comparison closure including OutcomeDeployOperation", "entry with tree promotion"), strict=True)):
        require((row["start"], row["end"]) == (addr, addr+size), "range")
        windows.append(dict(id=WINDOW_PREFIX+format(addr, "x"), target="node115", component="foundation",
                  label="L1Map ValidatorL1VoteAction "+role,
                  start=addr, end=addr+size, target_body_sha256=row["target_body_sha256"],
                  source_kind="Rust L1Map entry with derived Ord and 128-byte value model",
                  source=dict(path=body, offset=row["source_offset"], length=size, encoding="binary",
                              body_sha256=row["source_body_sha256"]),
                  boundary_basis="Complete #115 FDE and STT_FUNC with entry and search xrefs, CFI and LSDA checked",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={body: bodies_sha, evidence: census_sha})


def main():
    im = c.load_image(expected=c.TARGET)
    print("RE-001 #3906 node115", c.TARGET, "capstone", capstone.__version__, flush=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    for path in [HERE/"entry.rs", ORDER/"base-types/src/lib.rs", ORDER/"src/action.rs", ORDER/"src/l1_map.rs",
                 ROOT/"src/node115-base/src/l1_map.rs", SEARCH_PACKET/"census.py", ring.COMMON]:
        print(path.relative_to(ROOT), c.digest(path.read_bytes()), flush=True)
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    links = ring.links(im, rows)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        first, second, negative = [Path(tmp)/n for n in ("first", "second", "negative")]
        for d in (first, second, negative):
            d.mkdir()
        result = build(first, test=True)
        require(result == build(second), "two builds")
        (search, order, jt, rels), entry, direct, lengths, iterator = result
        fields = entry_fields(entry, lengths, search, im, rows)
        entry_row = compare_body(im, rows, ENTRY, entry, fields, entry_frame)
        entry_row.update(source_offset=len(order[1]), helper_sizes=lengths)
        record = check_order(im, rows, order)
        record["source_offset"] = 0
        switches = tables(im, order, jt, rels)
        helpers = compare_links(im, rows, search, order, direct)
        key_drop = next(n for o, _, _, n in entry[2] if o == 472)
        guard_fields = [(21, 4, -4, "dying_next", 0x390a340), (79, 4, -4, key_drop, 0x38fce20),
                        (87, 4, -4, "entry..Vote", 0x38fb430), (98, 4, -4, "dying_next", 0x390a340),
                        (129, 4, -4, "entry..Vote", 0x38fb430), (137, 9, -4, "panic_in_cleanup", 0x64df4c0),
                        (148, 4, -4, "DropGuard", 0x38f4e00), (156, 4, -4, "_Unwind_Resume", 0x63f0a50),
                        (162, 9, -4, "panic_in_cleanup", 0x64df4c0)]
        helpers["verified"].append(compare_body(im, rows, 0x393e830, iterator, guard_fields, entry_frame))
        alt_s, alt_o = build(negative, reverse=True)
        print("reverse key", len(alt_s[1]), len(alt_o[1]), flush=True)
        require(alt_s[1] == search[1] and len(alt_o[1]) != len(order[1]), "reverse control")
        (Path(tmp)/"single").mkdir()
        alt_entry = build(Path(tmp)/"single", single=True)
        print("without split_off", len(alt_entry[1]), flush=True)
        require(len(alt_entry[1]) != 826 and any("search_tree" in n for *_, n in alt_entry[2]), "tree control")
    doc = dict(single_user=dict(text=alt_entry[1].hex(), operands=alt_entry[2]), target_sha256=c.TARGET, records=[record, entry_row], links=links, switches=switches, helpers=helpers,
               control=dict(reverse=True, search_sha256=c.digest(alt_s[1]), order_sha256=c.digest(alt_o[1]),
                            length=len(alt_o[1]), operands=alt_o[2]))
    for path, data in [(HERE/"bodies.bin", order[1]+entry[1]), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
