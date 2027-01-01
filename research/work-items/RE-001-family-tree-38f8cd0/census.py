"""RE-001 #3906. String to column family tree cleanup. See README for comparison scope."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "visitor", HERE.parents[2] / "research/work-items/RE-001-map-evm-state-378eb40/census.py")
visitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitor)
model, require, digest = visitor.model, visitor.require, visitor.digest
WINDOW_PREFIX = "node115-core-family-tree-"
DROP = "core::ptr::drop_in_place::<"
FREE = visitor.FREE
GOT = {0x64df4a0: 0x635de30, 0x64df830: 0x1680c10, 0x64e20a0: 0x5d343c0}
UNWRAP = (9, "core::option::unwrap_failed", 0x64df830)
DESTROY = (9, "rocksdb_column_family_handle_destroy", 0x64e20a0)
TREE = "alloc::collections::btree::map::BTreeMap<alloc::string::String, state::Family>"
SYMBOL = DROP + TREE + ">"
START = 0x38f8cd0
SITES = {START: (SYMBOL, [FREE, DESTROY, FREE, FREE, FREE, (2, "Location", 0x646ebc0),
                          UNWRAP, (2, "Location", 0x646ec38), UNWRAP])}


def context(image, start):
    parent = 0x38fbf60
    code = image.read(parent, image.fdes[parent]-parent, ".text")
    require(digest(code) == "0b912b3e98c5572ffa5e1364e7c84313bdb79aa779b79c657d9da0d199a57ed5",
            "hub drop")
    calls = {}
    for pc in (0x38fbf85, 0x38fc024):
        prefix = bytes.fromhex("4c89ff")
        raw = image.read(pc-len(prefix), len(prefix)+5, ".text")
        require(parent <= pc-len(prefix) and pc+5 <= image.fdes[parent] and
                raw == prefix+bytes([0xe8])+struct.pack("<i", start-pc-5), "caller")
        calls[hex(pc)] = raw.hex()
    return dict(owner=hex(parent), end=hex(image.fdes[parent]), sha256=digest(code), calls=calls)


def native(image):
    address = GOT[DESTROY[2]]
    target = image.read(address, image.fdes[address]-address, ".text")
    path = Path("research/work-items/RE-002-node115-rocksdb-snappy-text-tail/linked-code.bin")
    require(len(target) == 36 and path.read_bytes()[863:899] == target and
            digest(target) == "0d6aebceccb5029365a4ae0fa3bb151cbeecc99cbbc285ce5ab1bfdd105a16f1",
            "linked RocksDB destructor")
    return dict(address=hex(address), path=str(path), offset=863, raw=target.hex(), sha256=digest(target))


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


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    starts = [row["start"] for row in records]
    require(len(set(starts)) == len(starts), "duplicate record start")
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-core", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 core drop glue, String and opaque RocksDB column family handle",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, LSDA, Locations and operand checks",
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
    fields = []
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
        else:
            raise ValueError("unexpected relocation")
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
    swapped = bytearray(code)
    off = fields[1]["offset"]
    struct.pack_into("<i", swapped, off, FREE[2]-start-off-4)
    require(model.same(dict(body=body.hex(), fields=fields), swapped) and
            not accepts(swapped), "wrong destructor GOT")
    return body, dict(swapped_offset=off, start=start, end=end, symbol=symbol, source_offset=offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      raw_target=code.hex(), context=context(image, start),
                      unwind=unwind(unit, sym, image, frame), relocations=fields, native=native(image))


def inspect(directory, image, frames):
    objects = model.Objects(directory / "probe" / "objects")
    body, row = compare(objects, image, frames[START], 0)
    misses = {}
    for name, symbol, length in [
        ("single", SYMBOL, 949),
        ("split", f"<{TREE} as core::ops::drop::Drop>::drop", 255),
    ]:
        control = model.Objects(directory / name / "objects")
        (unit, sym), = [(f, s) for f in control.files for s in f["symbols"]
                        if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                        and control.names[s.name] == symbol]
        wrong = control.data(unit, sym["st_shndx"])
        require(len(wrong) == sym["st_size"] == length, "CGU control")
        misses[name] = dict(symbol=symbol, length=len(wrong), sha256=digest(wrong))
    return body, [row], misses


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
    print("CGU controls", control)
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA", r["unwind"].get("lsda_bytes"))
    print("PASS contexts, operands, CFI, LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
