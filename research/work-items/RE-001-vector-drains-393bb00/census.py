"""RE-001 #3906. Four vector-valued tree iterator cleanups. See README for comparison scope."""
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
WINDOW_PREFIX = "node115-core-vector-drain-"
DROP = "core::ptr::drop_in_place::<"
FREE, RESUME = visitor.FREE, visitor.RESUME
PANIC = (9, "core::panicking::panic_in_cleanup", 0x64df4c0)
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30, 0x64df830: 0x1680c10}
UNWRAP = (9, "core::option::unwrap_failed", 0x64df830)
NEXT = [FREE]*4 + [(2, "Location", 0x646ebc0), UNWRAP, (2, "Location", 0x646ec38), UNWRAP]
IT = "alloc::collections::btree::map::IntoIter"
SITES, CHILDREN = {}, {}
for start, key, value, advance, payload, guard in [
    (0x393bb00, "[u64; 2: usize]", "Pair<9", 0x390b5b0, None, None),
    (0x393bd90, "u64", "Pair<7", 0x3905a40, None, None),
    (0x393dc20, "[u8; 12: usize]", "Row<39", 0x390ae50, 0x3d8e910, 0x38f3d50),
    (0x393f740, "[u8; 20: usize]", "Row<42", 0x3904b80, 0x3d85960, 0x38f5400),
]:
    kv = f"{key}, alloc::vec::Vec<state::{value}: usize>>"
    step = (4, f"<{IT}<{kv}>>::dying_next", advance)
    CHILDREN[advance] = NEXT
    ops = [step, FREE, step]
    if guard:
        destructor = (4, f"<state::{value.replace('Row', 'Payload')}: usize> as core::ops::drop::Drop>::drop", payload)
        cleanup = (4, f"{DROP}<{IT}<_, _, _> as core::ops::drop::Drop>::drop::DropGuard<{kv}, alloc::alloc::Global>>", guard)
        ops += [destructor, destructor, FREE]
        CHILDREN[guard] = ops + [RESUME, PANIC]
        ops += [cleanup, RESUME, PANIC, PANIC]
    SITES[start] = (f"{DROP}{IT}<{kv}>>", ops)


def context(image, start):
    if start not in (0x393bb00, 0x393bd90, 0x393dc20, 0x393f740):
        raise ValueError('unknown vector-drain start: %#x' % start)
    owner, pc = {
        0x393bb00: (0x3932670, 0x39326c6), 0x393bd90: (0x44e0040, 0x44e00d6),
        0x393dc20: (0x392f720, 0x392f776), 0x393f740: (0x3932b00, 0x3932b56)
    }[start]
    prefix = bytes.fromhex("488d7c2408" if start == 0x393bd90 else "4889e7")
    raw = image.read(pc-len(prefix), len(prefix)+5, ".text")
    require(owner <= pc-len(prefix) and pc+5 <= image.fdes[owner] and
            raw == prefix+bytes([0xe8])+struct.pack("<i", start-pc-5), "caller")
    return dict(site=hex(pc), owner=hex(owner), end=hex(image.fdes[owner]), raw=raw.hex())


def location(objects, unit, ref, dest, image):
    n, at = ref["st_shndx"], ref["st_value"]
    rel = unit["relocs"][n][at]
    require(rel["r_info_type"] == 1, "path relocation")
    path = unit["symbols"][rel["r_info_sym"]]
    off = path["st_value"] + rel["r_addend"]
    src = objects.data(unit, path["st_shndx"])[off:off+95]
    line, col = {0x646ebc0: (600, 48), 0x646ec38: (198, 39)}[dest]
    require(src == image.read(image.relative[dest], 95) and src.endswith(b"/btree/navigate.rs")
            and objects.data(unit, n)[at:at+24] == image.read(dest, 24)
            == struct.pack("<QQII", 0, 95, line, col), "Location")
    return dict(path=src.decode(), line=line, column=col)


def helper(objects, unit, ref, dest, image):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    sec = ref["st_shndx"]
    if dest in (0x3d8e910, 0x3d85960):
        sym, = [s for s in unit["symbols"] if s["st_shndx"] == sec and
                s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
        body = objects.data(unit, sec)
        target = image.read(dest, image.fdes[dest]-dest, ".text")
        require(len(body) == sym["st_size"] != len(target), "opaque payload")
        return dict(symbol=objects.names[sym.name], status="opaque", start=dest,
                    source_length=len(body), target_length=len(target),
                    source_sha256=digest(body), target_sha256=digest(target))
    h = visitor.helper(objects, unit, ref, dest, image)
    for field, (kind, role, address) in zip(h["fields"], CHILDREN[dest], strict=True):
        require((field["kind"], field["destination"]) == (kind, hex(address)), "helper binding")
        rel = unit["relocs"][sec][field["offset"]]
        child = unit["symbols"][rel["r_info_sym"]]
        if kind == 2:
            field["location"] = location(objects, unit, child, address, image)
        else:
            require(objects.names[objects.name(unit, child)] == role, "helper operand")
        if kind == 9:
            require(image.relative[address] == GOT[address], "helper GOT")
        field["symbol"] = role
    return h


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-core", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 core drop glue, representative vector row layouts",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, applicable LSDA and operand checks",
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
    require(extra in (0, 4) and len(src) == n, "FDE lengths")
    if frame["lsda"] is None:
        rel = rels[at]
        require(rel["r_info_type"] == 2 and rel["r_addend"] == 0 and
                unit["symbols"][rel["r_info_sym"]]["st_shndx"] == sym["st_shndx"], "FDE code")
        require(src[12:17] == struct.pack("<IB", sym["st_size"], 0) and
                src[12:] == dst[12:] + bytes(extra), "range and CFI")
        return dict(frame, object_fde=src.hex(), target_fde=dst.hex(), extra_object_nops=extra)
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
    other, = [k for k in SITES if k != start and len(SITES[k][1]) == len(expected)]
    swapped = bytearray(code)
    changed = []
    for field, (_, _, dest) in zip(fields, SITES[other][1], strict=True):
        if hex(dest) != field["destination"]:
            off = field["offset"]
            struct.pack_into("<i", swapped, off, dest-start-off-4)
            changed.append(off)
    require(len(changed) == (2 if len(expected) == 3 else 5) and model.same(dict(body=body.hex(), fields=fields), swapped)
            and not accepts(swapped), "swapped helpers")
    return body, dict(swapped_offsets=changed, start=start, end=end, symbol=symbol, source_offset=offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      raw_target=code.hex(), context=context(image, start),
                      unwind=unwind(unit, sym, image, frame), relocations=fields, helpers=helpers)


def inspect(directory, image, frames):
    bodies, records = b"", []
    objects = model.Objects(directory / "probe" / "objects")
    control = model.Objects(directory / "inline" / "objects")
    misses = {}
    for start in SITES:
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
        if len(body) == 290:
            (unit, sym), = [(f, s) for f in control.files for s in f["symbols"]
                            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                            and control.names[s.name] == row["symbol"]]
            wrong = control.data(unit, sym["st_shndx"])
            require(len(wrong) == sym["st_size"] == 305, "inlining control")
            misses[hex(start)] = dict(length=len(wrong), sha256=digest(wrong))
    return bodies, records, misses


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
    print("inlined payload control", control)
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA", r["unwind"].get("lsda_bytes"))
    print("PASS contexts, operands, CFI, LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
