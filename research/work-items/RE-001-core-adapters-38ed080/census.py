"""Static comparison of four #115 core instantiations, including the relocated edges."""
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
WINDOW_PREFIX = "node115-core-foundation-adapters-"
HALF = (4, "core::ptr::drop_in_place::<cleanup::Half>", 0x38f0490)
UINT = "ruint::Uint<256: usize, 4: usize> as core::fmt::Debug>::fmt"
SITES = {
    0x38ed080: ("core::ptr::drop_in_place::<[cleanup::Half; 2: usize]>",
                [HALF, HALF, visitor.RESUME, (9, "core::panicking::panic_in_cleanup", 0x64df4c0)]),
    0x38f2d80: ("core::ptr::drop_in_place::<cleanup::Folder>", [visitor.FREE]),
    0x38faba0: ("core::ptr::drop_in_place::<star::Star>", [
        (4, "core::ptr::drop_in_place::<star::l1_map::L1Map<alloc::string::String, alloc::string::String>>",
         0x38f35f0), (2, "proxy switch", 0x79ead8), visitor.FREE, visitor.FREE]),
    0x3c4c810: ("<&&" + UINT, [(4, "<" + UINT, 0x43be0a0)]),
}
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    seen = set()
    for i, row in enumerate(records):
        start = row["start"]
        if start in seen:
            raise ValueError("duplicate window start")
        seen.add(start)
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            dependency="rust-core", label=f"{row['symbol']} (representative layout, {start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=row["source_offset"],
                        length=row["end"]-start, body_sha256=row["source_body_sha256"]),
            source_kind="Rust 1.95.0 core, layout models and vendored ruint 1.21.1",
            boundary_basis="Complete .eh_frame FDE and object STT_FUNC with caller or vtable and operand checks",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def context(image, start):
    if start == 0x38faba0:
        base, site = 0x79e718, 0x38f80b2
        require(image.fdes[0x38f74f0] == 0x38f84fc, "outer drop")
        entry = base + 4*(202-135)
        require(base + struct.unpack("<i", image.read(entry, 4))[0] == 0x38f79ec, "outer arm")
        test = image.read(0x38f79ec, 14)
        require(test == bytes.fromhex("0fb643084883f8100f8789060000"), "nested tag above 16")
        tail = image.read(site, 5)
        require(tail == b"\xe9"+struct.pack("<i", start-site-5), "tail jump")
        return dict(caller="0x38f74f0", site=hex(site), tail=tail.hex(), outer_entry=hex(entry),
                    nested_test=test.hex(), cleanup=image.read(0x38f8083, 47).hex())
    out = {}
    if start != 0x3c4c810:
        owner, pc = (0x38cca40, 0x38ccc0a) if start == 0x38ed080 else (0x3876290, 0x3876b65)
        require(owner < pc <= image.fdes[owner]-5, "caller range")
        call = image.read(pc, 5, ".text")
        require(call == b"\xe8" + struct.pack("<i", start-pc-5), "caller")
        out.update(caller=hex(owner), site=hex(pc), call=call.hex())
    if start != 0x38f2d80:
        base, words = ((0x646edd8, [start, 64, 8, 0x46f4af0, 0x46f46d0])
                       if start == 0x38ed080 else (0x6487c38, [0, 8, 8, start]))
        for i, expected in enumerate(words):
            a = base + 8*i
            if expected > 64:
                require(image.relative[a] == expected and expected in image.fdes, "vtable target")
            else:
                require(a not in image.relative and struct.unpack("<Q", image.read(a, 8))[0]
                        == expected, "vtable layout")
        out.update(table=hex(base), resolved=[hex(x) for x in words])
    return out


def unwind(unit, sym, image, frame):
    if frame["lsda"] is not None:
        return visitor.unwind(unit, sym, image, frame)
    section = unit["elf"].get_section_by_name
    off, = [r["r_offset"] for r in section(".rela.eh_frame").iter_relocations()
            if unit["symbols"][r["r_info_sym"]]["st_shndx"] == sym["st_shndx"]]
    data = section(".eh_frame").data()
    length = struct.unpack_from("<I", data, off-8)[0]+4
    src = data[off-8:off-8+length]
    dst = image.read(frame["fde"], length, ".eh_frame")
    require(src[16] == 0 and src[:4]+src[12:] == dst[:4]+dst[12:], "simple FDE")
    return dict(frame, cfi=src[17:].hex())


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
            table = objects.constant(unit, ref, -4, sec)["table"]
            raw = image.read(dest, 24, ".rodata")
            require(table == [dest + n - start for n, in struct.iter_unpack("<i", raw)]
                    and table == [82, 82, 82, 90, 178, 109], "all six proxy arms")
            field.update(target_table=raw.hex(), relative_to_function=table)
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
            source, callee = ((unit, ref) if ref["st_shndx"] != "SHN_UNDEF"
                              else objects.globals[ref.name])
            helper = objects.data(source, callee["st_shndx"])
            target = image.read(dest, image.fdes[dest]-dest, ".text")
            helpers[hex(dest)] = dict(symbol=name, source_length=len(helper), target_length=len(target),
                                      source_sha256=digest(helper), target_sha256=digest(target))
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
                      unwind=unwind(unit, sym, image, frame), relocations=fields, helpers=helpers)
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
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    body, rows = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows), "build drift")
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
