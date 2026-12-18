"""RE-010 #3919. Exchange flush unwind paths, both array widths and shared payload."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import shutil
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = spec_from_file_location("event", HERE.parent/"RE-010-i3919-exchange-event-append/census.py")
event = module_from_spec(spec)
spec.loader.exec_module(event)
c, require = event.c, event.require
WINDOW_PREFIX = "node115-i3919-flush-cleanup-"
SPOT, PERP, DATA = 0x2301ab0, 0x22ff600, 0x2438460
NODE, CHILD, OPT = 0x2437740, 0x230af10, 0x243a3f0
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
NAMES = {SPOT: "exch..Side$LT$7_usize", PERP: "exch..Side$LT$6_usize",
         DATA: "drop_in_place$LT$exch..Data$GT$", NODE: "drop_in_place$LT$exch..Node$GT$",
         OPT: "drop_in_place$LT$core..option..Option$LT$alloc..vec..Vec"}
FIELDS = {
    SPOT: [(26, *FREE)], PERP: [(26, *FREE)], OPT: [(25, *FREE)],
    DATA: [(53, 4, NAMES[NODE], NODE), (81, 4, NAMES[NODE], NODE), (127, *FREE),
           (164, 4, NAMES[OPT], OPT), (172, *event.RESUME)],
    NODE: [(30, *FREE), (51, *FREE), (97, 4, NAMES[NODE], CHILD), (129, *FREE),
           (164, *FREE), (209, 4, NAMES[NODE], CHILD), (240, *event.RESUME),
           (258, *FREE), (279, *FREE), (287, *event.RESUME), (293, *event.PANIC)]
}
FIELDS[CHILD] = FIELDS[NODE]


def build(directory, probe):
    functions, frames = {}, {}

    def collect(elf, table, sym, sec):
        for addr, part in NAMES.items():
            if part in sym.name:
                break
        else:
            return
        require(sym["st_size"] == sec.data_size and sym["st_value"] == 0, "source extent")
        ops = []
        for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations():
            ref = table.get_symbol(r["r_info_sym"])
            name = ref.name
            if not name:
                require(ref["st_info"]["type"] == "STT_SECTION" and not ref["st_value"], "section")
                name = elf.get_section(ref["st_shndx"]).name.removeprefix(".text.")
            ops.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
        function = sym.name, sec.data(), ops
        if addr == NODE and sym["st_info"]["bind"] != "STB_LOCAL":
            addr = CHILD
        require(addr not in functions, "ambiguous symbol")
        functions[addr] = function
        rel = elf.get_section_by_name(".rela.eh_frame")
        refs = {table.get_symbol(r["r_info_sym"])["st_shndx"]: r["r_offset"]
                for r in rel.iter_relocations() if r["r_info_type"] == 2 and not r["r_addend"]}
        at = refs[sym["st_shndx"]] - 8
        eh = elf.get_section_by_name(".eh_frame").data()
        pos = at + 4 - struct.unpack_from("<I", eh, at+4)[0]
        size, = struct.unpack_from("<I", eh, at)
        cie_size, = struct.unpack_from("<I", eh, pos)
        lsda = elf.get_section_by_name(".gcc_except_table."+sym.name)
        if lsda:
            require(refs[elf.get_section_index(lsda.name)] == at+17, "LSDA PC32")
            slot = "DW.ref.rust_eh_personality"
            require(refs[elf.get_section_index(".data."+slot)] == pos+19, "personality PC32")
            entry, = elf.get_section_by_name(".rela.data."+slot).iter_relocations()
            require((entry["r_offset"], entry["r_info_type"], entry["r_addend"]) == (0, 1, 0)
                    and table.get_symbol(entry["r_info_sym"]).name == "rust_eh_personality", "personality")
        frames[addr] = eh[pos:pos+4+cie_size], eh[at:at+4+size], lsda.data() if lsda else None

    event.build(directory, probe, {}, collect)
    require(functions.keys() == FIELDS.keys(), "probe set")
    return functions, frames


def frame(im, row, cie, fde, lsda):
    start = row["start"]
    c.START = start
    require(struct.unpack_from("<IB", fde, 12) == (row["end"]-start, 4 if lsda else 0), "FDE")
    p = im.offset(row["fde"])
    target = im.blob[p:p+4+struct.unpack_from("<I", im.blob, p)[0]]
    if lsda:
        if start != DATA:
            return event.frames(im, start, row, cie, fde, lsda, (28, 16))
        require(c.decode(lsda)[1] == [[49, 8, 149, 0], [80, 5, 139, 0], [85, 91, 0, 0]], "call sites")
        pos = im.offset(row["lsda"])
        require(im.blob[pos:pos+len(lsda)] == lsda, "LSDA bytes")
        placed_cie, placed = c.place_unwind(cie, fde, row, 0x64efa28)
    else:
        require(row["lsda"] is None and fde[8:12] == bytes(4), "no LSDA")
        placed_cie, placed = cie, bytearray(fde)
        struct.pack_into("<Ii", placed, 4, row["fde"]+4-row["cie"], start-row["fde"]-8)
    pos = im.offset(row["cie"])
    require(im.blob[pos:pos+len(cie)] == placed_cie, "CIE")
    print(hex(start), "CIE", len(cie), "FDE", len(placed), "vs", len(target), "LSDA", lsda and lsda.hex())
    require(len(placed)-len(target) in (0, 4) and placed[4:] == target[4:]+bytes(len(placed)-len(target)), "CFI")
    return dict(addresses=row, cie=cie.hex(), placed_cie=placed_cie.hex(), source=fde.hex(),
                placed=placed.hex(), target=target.hex(), lsda=lsda and lsda.hex())


def callers(im, rows):
    base, text = im.text_bytes()
    links = {}
    for parent, clone, cleanup, sites, pad, call, data in [
        (0x241a3c0, 0x296cfa0, SPOT, (0x241aa4a, 0x241aaba), 0x241af61, 0x241af77, 0x241b061),
        (0x2419810, 0x296d3c0, PERP, (0x2419d32, 0x2419db2), 0x241a1df, 0x241a1f2, 0x241a383),
    ]:
        row, = [r for r in rows if r["start"] == parent]
        p = im.offset(row["lsda"])
        require(im.blob[p:p+2] == b"\xff\x9b", "parent LSDA")
        i = c.uleb(im.blob, p+2, p+10)[1]
        table, actions = c.decode(b"\xff\xff"+im.blob[i:i+512])
        contexts = {}
        for site, dest in [*[(s, clone) for s in sites], (call, cleanup), (data, DATA)]:
            offset = site-base
            require(parent <= site < row["end"] and text[offset] == 0xe8 and
                    site+5+struct.unpack_from("<i", text, offset+1)[0] == dest, "direct call")
            contexts[site] = text[offset-24:offset+10].hex()
            if site in sites:
                action, = [(x, n, l, a) for x, n, l, a in actions if parent+x <= site < parent+x+n]
                require(action[2:] == (pad-parent, 0), "landing pad")
        require(text[call-base-3:call-base].hex() == "4c89f6", "R14 count")
        require(text[sites[0]-base-32:sites[0]-base].count(bytes.fromhex("4531f6")) == 1 and
                text[sites[1]-base-32:sites[1]-base].count(bytes.fromhex("41be01000000")) == 1, "zero then one")
        links[parent] = dict(row=row, contexts=contexts, pad=pad, clone=im.exact_fde(clone),
                             lsda=im.blob[p:i+len(bytes.fromhex(table))-2].hex())
        print(hex(parent), "clone", hex(clone), "twice ->", hex(pad), "count 0/1 ->", hex(cleanup))
    return links


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    slots = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64efa28: 0x5cad7b0}
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()), "GOT")
    rows = c.eh_frame_records(im.blob)[1]
    links = callers(im, rows)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        functions, frames = build(d/"a", HERE/"probe")
        require((functions, frames) == build(d/"b", HERE/"probe"), "two clean builds")
        print("two clean builds agree")
        probe = d/"probe"
        shutil.copytree(HERE/"probe", probe)
        base = probe/"base/src/lib.rs"
        base.write_text(base.read_text().replace("../../../../", str(HERE.parent)+"/"))
        path = probe/"exch/src/lib.rs"
        path.write_text(path.read_text().replace("[u64; 4]", "[u64; 2]"))
        wrong, _ = build(d/"bad", probe)
    records, controls, bodies = [], {}, bytearray()
    for addr in (SPOT, PERP, DATA, OPT, NODE, CHILD):
        row, = [r for r in rows if r["start"] == addr]
        name, body, ops = functions[addr]
        # The recursive copies elsewhere have several other child targets.
        # Compare only the two linked instances and give neither new credit.
        group = [row] if addr in (NODE, CHILD) else rows
        record = event.check(im, addr, functions, group, FIELDS, 12 if addr == OPT else 1)
        record["frames"] = frame(im, row, *frames[addr])
        if addr in (NODE, CHILD, OPT):
            controls[addr] = dict(record=record, source=body.hex())
            continue
        record["source_offset"] = len(bodies)
        records.append(record)
        bodies.extend(body)
        _, bad, bad_ops = wrong[addr]
        require(len(body) == len(bad) and [o[:3] for o in ops] == [o[:3] for o in bad_ops], "control shape")
        diff = [(i, a, b) for i, (a, b) in enumerate(zip(body, bad)) if a != b]
        print(hex(addr), "16-byte row control", diff)
        require(len(diff) == (1 if addr == DATA else 2) and all((a,b) == (5,4) for _,a,b in diff), "row width")
        controls[addr] = dict(wrong=bad.hex(), operands=bad_ops, differences=diff)
    diff = [i for i, (a, b) in enumerate(zip(functions[SPOT][1], functions[PERP][1])) if a != b]
    require(diff == [19, 35], "opposite route control")
    print("route differences", diff)
    doc = dict(target_sha256=c.TARGET, records=records, controls=controls, slots=slots, callers=links)
    for path, data in [(HERE/"bodies.bin", bodies), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.save:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive " + path.name)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet + "/bodies.bin", packet + "/census.json"
    windows = []
    labels = {SPOT: "296-byte side slice", PERP: "288-byte side slice", DATA: "shared nested payload"}
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), component="exchange", dependency="rust-core",
            target="node115", start=start, end=row["end"],
            label="Flush unwind drop_in_place for " + labels[start],
            source=dict(path=path, encoding="binary", offset=row["source_offset"], length=row["end"]-start,
                        body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 drop glue with independently modeled exchange records",
            boundary_basis="Complete #115 FDE and STT_FUNC, flush callers 0x2419810 or 0x241a3c0",
            target_body_sha256=row["target_body_sha256"], evidence=evidence,
            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
