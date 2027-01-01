"""RE-001 #3906. Two market cleanup instances. See README for comparison scope."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "visitor", HERE.parents[2] / "research/work-items/RE-001-map-evm-state-378eb40/census.py")
visitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitor)
model, require, digest = visitor.model, visitor.require, visitor.digest
WINDOW_PREFIX = "node115-core-market-cleanup-"
DROP = "core::ptr::drop_in_place::<"
FREE, RESUME = visitor.FREE, visitor.RESUME
PANIC = (9, "core::panicking::panic_in_cleanup", 0x64df4c0)
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30, 0x64df520: 0x1681da0}
OVERFLOW = [(2, "Location", 0x647a820), (2, "Location", 0x647a910),
            (9, "core::panicking::panic_const::panic_const_add_overflow", 0x64df520)]
BUCKET = "indexmap::Bucket<[u8; 20: usize], state::Track>"
ITEM = (4, DROP + BUCKET + ">", 0x3d823c0)
VEC = (4, f"{DROP}alloc::vec::Vec<{BUCKET}>>", 0x38ecf10)
MAP = DROP + "indexmap::map::IndexMap<"
KEYS = MAP + "u64, u64, core::hash::BuildHasherDefault<std::hash::random::DefaultHasher>>>"
TRACK = MAP + "[u8; 20: usize], state::Track>>"
SITES = {}
for root, marker, levels, users, slots in [
    (0x38ff0f0, "First", 0x38f0490, 0x38ee570, 0x38eb630),
    (0x38eb770, "Second", 0x38eba70, 0x38ee690, 0x38ecd30),
]:
    prefix = DROP + "state::l1_map::L1Map<"
    half = (4, prefix + f"u64, state::Level<state::{marker}>>>", levels)
    rows = (4, prefix + f"[u8; 20: usize], state::Value<state::{marker}>>>", users)
    slab = (4, DROP + f"state::Slab<state::{marker}>>", slots)
    SITES[root] = (DROP + f"state::Outer<state::{marker}>>",
                   [half, FREE, FREE, FREE, ITEM, FREE, FREE, FREE, rows,
                    *OVERFLOW, *OVERFLOW, VEC, PANIC, FREE, ITEM, FREE, PANIC,
                    half, (4, KEYS, 0x38eea60), (4, TRACK, 0x38f9f10),
                    slab, rows, RESUME, PANIC, PANIC])


def location(objects, unit, ref, dest, image):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    n, at = ref["st_shndx"], ref["st_value"]
    line, col = {0x647a820: (2489, 9), 0x647a910: (169, 43)}[dest]
    rel = unit["relocs"][n][at]
    require(rel["r_info_type"] == 1, "file path relocation")
    path = unit["symbols"][rel["r_info_sym"]]
    start = path["st_value"] + rel["r_addend"]
    suffix = b"/hashbrown-0.15.2/src/raw/mod.rs"
    src = b"./src/node115-risk-spot-hold-reserve/vendor" + suffix
    dst = b"/home/ubuntu/hl/code_Mainnet/z_vendor" + suffix
    require(objects.data(unit, path["st_shndx"])[start:start+len(src)] == src and
            image.read(image.relative[dest], len(dst)) == dst, "vendor paths")
    require(objects.data(unit, n)[at:at+24] == struct.pack("<QQII", 0, len(src), line, col) and
            image.read(dest, 24) == struct.pack("<QQII", 0, len(dst), line, col), "locations")
    return dict(source_file=src.decode(), target_file=dst.decode(), line=line, column=col)


def context(image, start):
    callers = {
        0x38ff0f0: [(0x389b9f0, 0x389bbc1), (0x389e9b0, 0x389ec5d),
                    (0x38a06e0, 0x38a0904), (0x38a45d0, 0x38a47f6)],
        0x38eb770: [(0x389de90, 0x389e061), (0x389e0f0, 0x389e39d),
                    (0x38a7a10, 0x38a7c34), (0x38aa820, 0x38aaa46)],
    }
    calls = {}
    for (owner, pc), setup in zip(callers[start], ["488dbc2458010000", "488dbc2488020000",
                                                   "488d7c2420", "488dbc2458010000"], strict=True):
        prefix = bytes.fromhex(setup)
        raw = image.read(pc-len(prefix), len(prefix)+5, ".text")
        require(owner <= pc-len(prefix) and pc+5 <= image.fdes[owner] and
                raw == prefix+bytes([0xe8])+struct.pack("<i", start-pc-5), "caller")
        calls[hex(pc)] = dict(owner=hex(owner), end=hex(image.fdes[owner]), raw=raw.hex())
    return calls


def alternative(dest, image):
    if dest == ITEM[2]:
        packet, idx = "RE-010-alt-trading-state-json-decoders", 379
        sha = "b1fc7b1567e140ddeb021b9685a6f273d6321b9115f6d6714920c4b2d22ccf12"
        expected = [FREE[2]]*4 + [x[2] for x in OVERFLOW]*2 + [
            FREE[2], RESUME[2], FREE[2], 0x3d958e0, RESUME[2], PANIC[2]]
    else:
        packet, idx = "RE-008-alt-exchange-book-multi", {0x38eba70: 123, 0x38f0490: 124}[dest]
        sha = "0865f06cd6f4f834480d8feefdb9602b4352f5a1a26481c8c77a207ca014b2f9"
        expected = [0x458ba10, FREE[2], 0x3904420, FREE[2], 0x3904420, 0x392f260,
                    FREE[2], RESUME[2], FREE[2], 0x38f4f90, RESUME[2], PANIC[2]]
    path = HERE.parents[2] / "research/work-items" / packet
    data = (path / "census.json").read_bytes()
    require(digest(data) == sha, "reference census")
    row = json.loads(data)["windows"][idx]
    require(row["start"] == dest and row["end"] == image.fdes[dest], "reference range")
    code = image.read(dest, row["end"]-dest, ".text")
    pos = row["offset"]
    body = (path / "bodies.bin").read_bytes()[pos:pos+len(code)]
    fields = row["relocations"]
    require(digest(body) == row["body_sha256"] and digest(code) == row["target_body_sha256"]
            and model.same(dict(body=body.hex(), fields=fields), code), "reference comparison")
    targets = {}
    for f, target in zip(fields, expected, strict=True):
        off = f["offset"]
        require(f["addend"] == -4 and dest+off+4+struct.unpack_from("<i", code, off)[0] == target,
                "reference destination")
        targets[hex(off)] = hex(target)
    return dict(packet=packet, index=idx, source_sha256=digest(body), targets=targets)


def helper(objects, unit, ref, dest, image):
    mismatches = {0x38f0490: (742, 439), 0x38eba70: (742, 439), ITEM[2]: (350, 345),
                  0x38ee570: (363, 284), 0x38ee690: (363, 284)}
    if dest not in mismatches:
        h = visitor.helper(objects, unit, ref, dest, image)
        if ref["st_shndx"] == "SHN_UNDEF":
            unit, ref = objects.globals[ref.name]
        expected = {
            VEC[2]: [ITEM, FREE, ITEM, FREE, RESUME, PANIC],
            0x38eea60: [FREE, FREE, *OVERFLOW, FREE, RESUME],
            0x38f9f10: [FREE, ITEM, FREE, *OVERFLOW, VEC, PANIC, ITEM, FREE, RESUME, PANIC],
            0x38eb630: [FREE, FREE],
            0x38ecd30: [FREE, FREE],
        }
        for field, (kind, role, address) in zip(h["fields"], expected[dest], strict=True):
            require((field["kind"], field["destination"]) == (kind, hex(address)), "helper binding")
            rel = unit["relocs"][ref["st_shndx"]][field["offset"]]
            child = unit["symbols"][rel["r_info_sym"]]
            if kind == 2:
                field["location"] = location(objects, unit, child, address, image)
            else:
                require(objects.names[objects.name(unit, child)] == role, "helper operand")
            field["symbol"] = role
        return h
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    sec = ref["st_shndx"]
    sym, = [s for s in unit["symbols"] if s["st_shndx"] == sec and
            s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    body = objects.data(unit, sec)
    target = image.read(dest, image.fdes[dest]-dest, ".text")
    require(sym["st_value"] == 0 and len(body) == sym["st_size"] and
            (len(body), len(target)) == mismatches[dest], "helper extent")
    row = dict(symbol=objects.names[sym.name], source_length=len(body), target_length=len(target),
               source_sha256=digest(body), target_sha256=digest(target))
    if len(target) != 284:
        row["separate_build"] = alternative(dest, image)
    return row


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        if not row.get("target_body_sha256"):
            raise ValueError('empty target_body_sha256')
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-core", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 core drop glue, representative indexmap 2.7.1 layout",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, LSDA and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def unwind(unit, sym, image, frame):
    section = unit["elf"].get_section_by_name
    rels = {r["r_offset"]: r for r in section(".rela.eh_frame").iter_relocations()}
    at, = [i for i, r in rels.items() if unit["symbols"][r["r_info_sym"]]["st_shndx"] == sym["st_shndx"]]
    data = section(".eh_frame").data()
    n = 4 + struct.unpack_from("<I", data, at-8)[0]
    src = data[at-8:at-8+n]
    size = 4 + struct.unpack("<I", image.read(frame["fde"], 4, ".eh_frame"))[0]
    dst = image.read(frame["fde"], size, ".eh_frame")
    extra = n-size
    print(hex(frame["start"]), "object and ELF FDE lengths", n, size)
    require(extra == 0 and len(src) == n, "FDE lengths")
    require(src[12:17] == dst[12:17] == struct.pack("<IB", sym["st_size"], 4), "range and augmentation")
    require(src[21:] == dst[21:] + bytes(extra), "CFI and trailing DW_CFA_nop")
    lsda = section(".gcc_except_table." + sym.name)
    require(not section(".rela" + lsda.name) and lsda.data() ==
            image.read(frame["lsda"], len(lsda.data()), ".gcc_except_table"), "LSDA")
    for pos, target in [(at, sym["st_shndx"]), (at+9, unit["elf"].get_section_index(lsda.name))]:
        rel = rels[pos]
        require(rel["r_info_type"] == 2 and rel["r_addend"] == 0 and
                unit["symbols"][rel["r_info_sym"]]["st_shndx"] == target, "FDE relocation")
    return dict(frame, object_fde=src.hex(), target_fde=dst.hex(),
                extra_object_nops=extra, lsda_bytes=lsda.data().hex())


def compare(objects, image, frame, offset):
    start, end = frame["start"], frame["end"]
    symbol, expected = SITES[start]
    (unit, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                    and objects.names[s.name] == symbol]
    sec = sym["st_shndx"]
    body = objects.data(unit, sec)
    code = image.read(start, end-start, ".text")
    require(sym["st_value"] == 0 and len(body) == sym["st_size"] == len(code), "extent")
    fields, helpers = [], {}
    free = set(range(len(body)))
    for (off, r), (kind, name, dest) in zip(sorted(unit["relocs"][sec].items()), expected, strict=True):
        ref = unit["symbols"][r["r_info_sym"]]
        require((kind == 2 or objects.names[objects.name(unit, ref)] == name) and
                (r["r_info_type"], r["r_addend"]) == (kind, -4), "operand identity")
        require(set(range(off, off+4)) <= free and body[off:off+4] == bytes(4), "mask")
        free.difference_update(range(off, off+4))
        field = dict(offset=off, type=kind, addend=-4, symbol=name, destination=hex(dest))
        if kind == 2:
            field["location"] = location(objects, unit, ref, dest, image)
        elif kind == 9:
            require(image.relative[dest] == GOT[dest], "GOT binding")
            field["via_got"] = hex(GOT[dest])
        elif name == "_Unwind_Resume":
            elf = ELFFile(io.BytesIO(image.data))
            plt = elf.get_section_by_name(".plt")
            pos = dest-plt["sh_addr"]
            require(plt.data()[pos:pos+6] == b"\xff\x25"+struct.pack("<i", 0x64ee178-dest-6), "PLT")
            rel = elf.get_section_by_name(".rela.plt")
            entry, = [e for e in rel.iter_relocations() if e["r_offset"] == 0x64ee178]
            require(entry["r_info_type"] == 7 and
                    elf.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"]).name == name, "import")
        else:
            h = helper(objects, unit, ref, dest, image)
            require(h["symbol"] == name, "local call binding")
            helpers[hex(dest)] = h
        fields.append(field)

    def accepts(data):
        return model.same(dict(body=body.hex(), fields=fields), data) and all(
            start + f["offset"] + 4 + struct.unpack_from("<i", data, f["offset"])[0]
            == int(f["destination"], 16) for f in fields)

    require(accepts(code), "body and destinations")
    require(not accepts(code[:-1]) and not accepts(code+b"\0")
            and not accepts(image.read(start+1, len(body))), "bounds controls")
    for i in range(len(body)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not accepts(bad), "bit flip")
    other, = [k for k in SITES if k != start]
    swapped = bytearray(code)
    changed = []
    for field, (_, _, dest) in zip(fields, SITES[other][1], strict=True):
        if hex(dest) != field["destination"]:
            off = field["offset"]
            struct.pack_into("<i", swapped, off, dest-start-off-4)
            changed.append(off)
    require(len(changed) == 5 and model.same(dict(body=body.hex(), fields=fields), swapped)
            and not accepts(swapped), "swapped helpers")
    return body, dict(swapped_offsets=changed, start=start, end=end, symbol=symbol, source_offset=offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      raw_target=code.hex(), context=context(image, start),
                      unwind=unwind(unit, sym, image, frame), relocations=fields, helpers=helpers)


def inspect(directory, image, frames):
    bodies, records = b"", []
    for name, start in zip(["first", "second"], SITES, strict=True):
        objects = model.Objects(directory / name / "objects")
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    control = model.Objects(directory / "moved" / "objects")
    (unit, sym), = [(f, s) for f in control.files for s in f["symbols"]
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                    and control.names[s.name] == records[0]["symbol"]]
    wrong = control.data(unit, sym["st_shndx"])
    require(len(wrong) == sym["st_size"] == 764, "share width control")
    return bodies, records, dict(share_width=40, length=len(wrong), sha256=digest(wrong))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    body, rows, control = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows, control), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows, control=control)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    print("wider shares", control)
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA", r["unwind"].get("lsda_bytes"))
    print("PASS contexts, operands, CFI, LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
