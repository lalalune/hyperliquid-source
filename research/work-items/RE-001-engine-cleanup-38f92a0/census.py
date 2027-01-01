"""RE-001 #3906. Engine cleanup. Comparator adapted from RE-001-core-adapters-38ed080."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "visitor", HERE.parent / "RE-001-map-evm-state-378eb40/census.py")
visitor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(visitor)
model, require, digest = visitor.model, visitor.require, visitor.digest
WINDOW_PREFIX = "node115-core-engine-cleanup-"
START = 0x38f92a0
DROP = "core::ptr::drop_in_place::<"
MAP = (4, DROP + "core::result::Result<alloc::collections::vec_deque::VecDeque<[u64; 5: usize]>, "
       "alloc::collections::btree::map::BTreeMap<u64, [u64; 4: usize]>>>", 0x38eaae0)
WRITER = (4, DROP + "engine::Writer>", 0x38f9130)
OBSERVER = (4, DROP + "engine::Metrics>", 0x38f9e50)
SITES = {START: (DROP + "core::option::Option<engine::Tagged>>", [
    visitor.FREE, visitor.FREE, visitor.FREE, visitor.FREE, MAP, WRITER, WRITER, OBSERVER,
    visitor.FREE, (2, "Location", 0x646ebc0), (9, "core::option::unwrap_failed", 0x64df830),
    WRITER, WRITER, OBSERVER, visitor.RESUME, (9, "core::panicking::panic_in_cleanup", 0x64df4c0)])}
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30, 0x64df830: 0x1680c10}


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    extents = sorted((row["source_offset"], row["source_offset"] + row["end"] - row["start"]) for row in records)
    require(all(a[1] <= b[0] for a, b in zip(extents, extents[1:])), "overlapping source extents")
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-core", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 core drop glue, node115-base L1Map and representative engine layout",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, LSDA and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def context(image, start):
    owner = 0x38c6590
    require(image.fdes[owner] == 0x38c66ec and image.relative[0x64e80e8] == owner, "fill")
    require(image.read(0x38c65a1, 12).hex() == "48c744240802000000833e02", "tag")
    for pc in (0x38c65bc, 0x38c65d1, 0x38c6667):
        require(image.read(pc, 5) == bytes.fromhex("ba20040000"), "copy extent")
    calls = {}
    for pc in (0x38c65e1, 0x38c66d9):
        call = image.read(pc, 5, ".text")
        require(call == b"\xe8" + struct.pack("<i", start-pc-5), "fill call")
        calls[hex(pc)] = call.hex()
    return dict(caller=hex(owner), slot="0x64e80e8", calls=calls, fill=image.read(owner, 348).hex())


def location(objects, unit, ref, address, image):
    n, at = ref["st_shndx"], ref["st_value"]
    obj = objects.data(unit, n)[at:at+24]
    target = image.read(address, 24)
    require(obj[8:] == target[8:] == struct.pack("<QII", 95, 600, 48), "Location")
    rel = unit["relocs"][n][at]
    require(rel["r_info_type"] == 1, "path relocation")
    path = unit["symbols"][rel["r_info_sym"]]
    start = path["st_value"] + rel["r_addend"]
    source = objects.data(unit, path["st_shndx"])[start:start+95]
    require(source == image.read(image.relative[address], 95)
            and source.endswith(b"/alloc/src/collections/btree/navigate.rs"), "tree path")
    return dict(path=source.decode(), line=600, column=48, raw=target.hex())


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
            field.update(location(objects, unit, ref, dest, image))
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
            if dest == WRITER[2]:
                helper = objects.data(unit, ref["st_shndx"])
                target = image.read(dest, image.fdes[dest]-dest, ".text")
                helpers[hex(dest)] = dict(symbol=name, source_length=len(helper), target_length=len(target),
                                          source_sha256=digest(helper), target_sha256=digest(target))
            else:
                h = visitor.helper(objects, unit, ref, dest, image)
                helpers[hex(dest)] = h
                if dest == MAP[2]:
                    require([int(x["destination"], 16) for x in h["fields"]] ==
                            [visitor.FREE[2]]*4 + [0x646ebc0, 0x64df830], "tree edges")
                if dest == OBSERVER[2]:
                    require([int(x["destination"], 16) for x in h["fields"]] ==
                            [visitor.FREE[2]]*3 + [WRITER[2]]*3 + [visitor.RESUME[2], 0x64df4c0],
                            "observer edges")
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
    return body, dict(start=start, end=end, symbol=symbol, source_offset=offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      raw_target=code.hex(), context=context(image, start),
                      unwind=visitor.unwind(unit, sym, image, frame), relocations=fields, helpers=helpers)


def check_control(directory, image, row):
    objects = model.Objects(directory / "objects")
    (unit, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                    and objects.names[s.name] == row["symbol"]]
    sec = sym["st_shndx"]
    body = objects.data(unit, sec)
    code = image.read(START, image.fdes[START] - START)
    require(len(code) == len(body) == sym["st_size"], "negative extent")
    offsets = sorted(unit["relocs"][sec])
    require(offsets == [r["offset"] for r in row["relocations"]], "negative relocations")
    skip = {i for off in offsets for i in range(off, off+4)}
    diffs = [i for i in range(len(body)) if i not in skip and body[i] != code[i]]
    require(diffs == [p+i for p in (0x83, 0x233) for i in (0, 1, 2, 3, 5, 6, 7)], "negative drift")
    require(not model.same(dict(body=body.hex(), fields=row["relocations"]), code), "control")
    print("No standalone map contexts", digest(body), len(diffs), "unmasked differences")
    for pos in (0x83, 0x233):
        print(hex(pos), "source", body[pos:pos+8].hex(), "target", code[pos:pos+8].hex())


def inspect(directory, image, frames):
    objects = model.Objects(directory / "objects")
    bodies, records = b"", []
    for start in SITES:
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    return bodies, records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--control", type=Path)
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    body, rows = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows), "build drift")
    if args.control:
        check_control(args.control, image, rows[0])
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA", r["unwind"].get("lsda_bytes"))
        for address, h in r["helpers"].items():
            print(address, "helper extent", h["source_length"], "/", h["target_length"])
    print("PASS contexts, operands, CFI, LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
