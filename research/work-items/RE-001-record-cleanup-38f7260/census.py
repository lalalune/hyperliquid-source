"""RE-001 #3906. Record cleanup. Comparator adapted from RE-001-map-cleanup-38f67e0."""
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
WINDOW_PREFIX = "node115-core-record-cleanup-"
TOKEN, VAULT = 0x38f7260, 0x38f6670
DROP = "core::ptr::drop_in_place::<"
TREE = "alloc::collections::btree::map::BTreeMap"
ITER = "alloc::collections::btree::map::IntoIter"
USER = "[u8; 20: usize]"
FREE, RESUME = visitor.FREE, visitor.RESUME
PANIC = (9, "core::panicking::panic_in_cleanup", 0x64df4c0)
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}
SET_NEXT = (4, f"<{ITER}<{USER}, ()>>::dying_next", 0x39094e0)
MEMBER_NEXT = (4, f"<{ITER}<{USER}, [u64; 6: usize]>>::dying_next", 0x3913600)
OPTION = (4, f"{DROP}core::option::Option<{TREE}<{USER}, ()>>>", 0x38ebfb0)
ANNOTATION = (4, DROP + "state::Annotation>", 0x38f8500)
RELATION = (4, DROP + "state::Relation>", 0x38f90a0)
SITES = {
    TOKEN: (DROP + "state::Token>", [
        FREE, FREE, FREE, SET_NEXT, SET_NEXT, ANNOTATION, OPTION, ANNOTATION, RESUME, PANIC]),
    VAULT: (DROP + "state::Vault>", [
        FREE, FREE, FREE, MEMBER_NEXT, SET_NEXT, RELATION, RESUME, PANIC]),
}


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    if len({row['start'] for row in records}) != len(records):
        raise ValueError('duplicate record start')
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-core", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 core drop glue, node115-base L1Map and representative map layouts",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller, CFI, LSDA and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def context(image, start):
    if start == TOKEN:
        owner, end, pc = 0x38a0980, 0x38a0bb0, 0x38a0b40
        setup = "488dbc2490010000"
        require(image.read(0x38a09e0, 7).hex() == "4869fd58010000", "token stride")
    else:
        owner, end, pc = 0x38f2200, 0x38f2262, 0x38f2241
        setup = "48694c2410b8000000488d3c084883c708"
    prefix = bytes.fromhex(setup)
    require(image.fdes[owner] == end, "caller")
    raw = image.read(pc-len(prefix), len(prefix)+5, ".text")
    require(raw == prefix + bytes([0xe8]) + struct.pack("<i", start-pc-5), "call and argument")
    return dict(caller=hex(owner), end=hex(end), call=hex(pc), raw=raw.hex())


def check_helper(objects, unit, ref, dest, image, name):
    row = visitor.helper(objects, unit, ref, dest, image)
    require("fields" in row and row["symbol"] == name, "helper")
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    unwrap = (9, "core::option::unwrap_failed", 0x64df830)
    expected = {
        0x38f8500: [FREE]*5,
        0x38ebfb0: [SET_NEXT],
        0x38f90a0: [SET_NEXT],
    }.get(dest, [FREE]*4 + [(2, "Location", 0x646ebc0), unwrap, (2, "Location", 0x646ec38), unwrap])
    relocs = unit["relocs"][ref["st_shndx"]]
    for field, (kind, role, address) in zip(row["fields"], expected, strict=True):
        require((field["kind"], field["destination"]) == (kind, hex(address)), "helper destination")
        field["symbol"] = role
        sym = unit["symbols"][relocs[field["offset"]]["r_info_sym"]]
        if kind == 2:
            n, at = sym["st_shndx"], sym["st_value"]
            data = objects.data(unit, n)[at:at+24]
            line, col = {0x646ebc0: (600, 48), 0x646ec38: (198, 39)}[address]
            require(data == image.read(address, 24) == struct.pack("<QQII", 0, 95, line, col),
                    "btree location")
            rel = unit["relocs"][n][at]
            require(rel["r_info_type"] == 1, "path relocation")
            path = unit["symbols"][rel["r_info_sym"]]
            start = path["st_value"] + rel["r_addend"]
            source = objects.data(unit, path["st_shndx"])[start:start+95]
            require(source == image.read(image.relative[address], 95)
                    and source.endswith(b"/alloc/src/collections/btree/navigate.rs"), "btree path")
            field.update(path=source.decode(), line=line, column=col)
        else:
            require(objects.names[objects.name(unit, sym)] == role, "helper symbol")
            if kind == 9:
                via = 0x1680c10 if address == unwrap[2] else GOT[address]
                require(image.relative[address] == via, "helper GOT")
                field["via_got"] = hex(via)
    return row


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
        require(objects.names[objects.name(unit, ref)] == name and
                (r["r_info_type"], r["r_addend"]) == (kind, -4), "operand identity")
        require(set(range(off, off+4)) <= free and body[off:off+4] == bytes(4), "mask")
        free.difference_update(range(off, off+4))
        field = dict(offset=off, type=kind, addend=-4, symbol=name, destination=hex(dest))
        if kind == 9:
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
            h = check_helper(objects, unit, ref, dest, image, name)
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
    start = row["start"]
    code = image.read(start, image.fdes[start] - start)
    if start == VAULT:
        require(len(body) == sym["st_size"] == 342 and len(code) == 358, "member width")
        print("narrower member", digest(body), len(body), "vs", len(code))
        return
    require(len(code) == len(body) == sym["st_size"], "negative extent")
    offsets = sorted(unit["relocs"][sec])
    require(offsets == [r["offset"] for r in row["relocations"]], "negative relocations")
    skip = {i for off in offsets for i in range(off, off+4)}
    diffs = [i for i in range(len(body)) if i not in skip and body[i] != code[i]]
    require(diffs == [89, 101, 108], "token offsets")
    require(not model.same(dict(body=body.hex(), fields=row["relocations"]), code), "control")
    print("moved set", digest(body), "unmasked differences", diffs)


def inspect(directory, image, frames):
    bodies, records = b"", []
    objects = model.Objects(directory / "base" / "objects")
    for start in SITES:
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    require(records[0]["helpers"]["0x39094e0"] == records[1]["helpers"]["0x39094e0"], "shared tree walk")
    return bodies, records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    body, rows = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows), "build drift")
    for b in args.builds:
        for row in rows:
            check_control(b / "bad", image, row)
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
            print(address, "helper extent", h["source_length"], "/", h["target_length"], "qualified" if "fields" in h else "open")
    print("PASS contexts, operands, CFI, LSDA, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
