"""RE-001 #3906. Compare complete node #115 80-, 96- and 160-byte map row visitors."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-001-map-evm-state-378eb40"
spec = importlib.util.spec_from_file_location("visitor", BASE / "census.py")
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)
model, unwind, location = prior.model, prior.unwind, prior.location
require, digest = model.require, model.digest
WINDOW_PREFIX = "node115-fp-map-pair-cleanup-"
MALLOC, FAIL, FREE = prior.MALLOC, prior.FAIL, prior.FREE
DUP, ERROR, RESUME = prior.DUP, prior.ERROR, prior.RESUME
PANIC = (9, "panic_in_cleanup", 0x64df4c0)
GOT = {**prior.GOT, 0x64e68b0: 0x43bc8a0, 0x64e6608: 0x43bbdb0, 0x64e67a8: 0x43bc0c0, 0x64df4c0: 0x1680cab}
# Caller FDE, direct call, row width, codec.
SITES = {
    0x377fb30: (0x3ca5220, 0x3ca5311, 80, "StrRead"),
    0x3786a50: (0x3126320, 0x3126503, 80, "ReadRefReader"),
    0x3787c70: (0x3126320, 0x3126818, 80, "Copied"),
    0x378adf0: (0x31e67c0, 0x31e6cb8, 96, "Copied"),
    0x378e040: (0x322d850, 0x322dd48, 160, "Copied"),
    0x379f730: (0x322d850, 0x322da33, 160, "ReadRefReader"),
    0x3792790: (0x3c7e270, 0x3c7e361, 96, "StrRead"),
    0x37b5d20: (0x31e67c0, 0x31e69a3, 96, "ReadRefReader"),
}


def expected_fields(stride, reader):
    small = stride == 80
    grow = (9, "RawVec::grow_one", 0x64e67a8 if small else 0x64e6608)
    build = (4, "L1Map::from_unique_rows", 0x3cba0a0 if small else 0x3cb3740)
    pair = (4, "drop pair", 0x3d833b0 if small else 0x3d89580)
    vector = (4, "drop Vec<pair>", 0x36d0c20 if small else 0x36d6720)
    pending = (4, "drop ValueA", 0x36df980) if small else (4, "drop ValueB", 0x36d2630)
    wide = stride == 160
    copy = [(9, "memcpy", 0x64df508)] if wide else []
    if wide:
        grow = (9, "RawVec::grow_one", 0x64e68b0)
        build = (4, "L1Map::from_unique_rows", 0x3cba660)
        pair = (4, "drop pair", 0x3d95770)
        vector = (4, "drop Vec<pair>", 0x36cee50)
        pending = (4, "drop Row", 0x36dc730)
    cleanup = [pending, PANIC, pair, FREE, RESUME, PANIC, vector, RESUME, PANIC]
    if reader == "StrRead":
        element = (4, "SeqAccess::next_element_seed", 0x3f578c0 if small else 0x3f74430)
        first = [grow, element] if small else [element, grow]
        return first + [pair, FREE, build, DUP, (4, "Error::custom", 0x46f3240)] + cleanup
    if reader == "Copied":
        byte = (4, "::visit_u8", 0x380d710 if small else 0x3807c40)
        if wide:
            byte = (4, "::visit_u8", 0x3809dd0)
        return [MALLOC, FAIL, *copy, byte, grow, build, pair, FREE, DUP, ERROR,
                (2, "Location", 0x6473f88), (9, "panic_const_add_overflow", 0x64df520)] + cleanup
    inner = (4, "Deserializer::any_inner", 0x32164c0 if small else 0x3055010)
    if wide:
        inner = (4, "Deserializer::any_inner", 0x31ddc10)
    return [MALLOC, *copy, inner, grow, build, pair, FREE, DUP, ERROR, FAIL] + cleanup


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        if start not in SITES:
            raise ValueError("unknown pair-cleanup site %#x" % start)
        label = "L1Map sequence visitor with separate pending and stored row cleanup, " + SITES[start][3]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            label=f"{label}, {r['stride']}-byte pair layout ({start:#x})",
            start=start, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["end"]-start, body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust P06 L1Map visitor with stand-in nested map and ordered key layouts",
            boundary_basis="Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA checked",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def helper(objects, unit, ref, address, image):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    sec = ref["st_shndx"]
    if ref["st_info"]["type"] == "STT_SECTION":
        ref, = [s for s in unit["symbols"] if s["st_shndx"] == sec
                and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    body = objects.data(unit, sec)
    target = image.read(address, image.fdes[address]-address, ".text")
    require(ref["st_value"] == 0 and len(body) == ref["st_size"]
            and ref["st_info"]["type"] == "STT_FUNC", "helper symbol")
    row = dict(start=address, symbol=objects.names[ref.name], source_length=len(body),
               target_length=len(target), source_sha256=digest(body), target_sha256=digest(target))
    if address in (0x3f578c0, 0x3f74430, 0x3cb3740, 0x31ddc10):
        require(len(body) != len(target), "recheck helper")
        return row
    fields = []
    for off, r in sorted(unit["relocs"][sec].items()):
        second_table = (address, off) in ((0x32164c0, 202), (0x3055010, 203))
        require(r["r_addend"] == (896 if second_table else -4) and r["r_info_type"] in (2, 4, 9)
                and 0 <= off <= len(body)-4, "helper field")
        fields.append(dict(offset=off, kind=r["r_info_type"], addend=r["r_addend"],
                           destination=hex(address+off+4+struct.unpack_from("<i", target, off)[0])))
    if address in (0x3cba0a0, 0x3cba660):
        # A failing candidate. Displacements decoded at its offsets are meaningless.
        mask = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
        require(len(body) == len(target), "constructor extent")
        bad = [i for i in range(len(body)) if i not in mask and body[i] != target[i]]
        require(len(bad) == (149 if address == 0x3cba0a0 else 194), "constructor control")
        return dict(row, differing_outside_source_fields=bad)
    require(model.same(dict(body=body.hex(), fields=fields), target), "helper body")
    if address in (0x32164c0, 0x3055010):
        for field, count in zip([f for f in fields if f["kind"] == 2][:2], [225, 18], strict=True):
            off = field["offset"]
            rel = unit["relocs"][sec][off]
            ref = unit["symbols"][rel["r_info_sym"]]
            table = objects.constant(unit, ref, rel["r_addend"], sec)["table"]
            require(len(table) == (243 if count == 225 else 18), "adjacent tables")
            table = table[:count]
            dest = int(field["destination"], 16)
            data = image.read(dest, count*4, ".rodata")
            require(len(table) == count and all(0 <= i < len(body) for i in table)
                    and table == [dest + v - address for v, in struct.iter_unpack("<i", data)],
                    "tuple dispatch")
            field.update(entries=count, table_sha256=digest(data))
    return dict(row, fields=fields, raw_equal=sum(x == y for x, y in zip(body, target)),
                outside=len(body)-4*len(fields))


def compare(objects, image, frame, source_offset):
    start = frame["start"]
    caller, pc, stride, reader = SITES[start]
    expected = expected_fields(stride, reader)
    key = "Rows<u64, p06rows::ValueA>" if stride == 80 else "Rows<p06rows::KeyB, p06rows::ValueB>"
    if stride == 160:
        key = "Rows<[u8; 32: usize], p06rows::Row>"
    code = image.read(start, frame["end"]-start, ".text")
    require(caller <= pc <= image.fdes[caller]-5 and
            image.read(pc, 5) == b"\xe8"+struct.pack("<i", start-pc-5), "caller")
    (f, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and
                 key in objects.names[s.name]
                 and "::visit_seq::<" in objects.names[s.name] and reader in objects.names[s.name]]
    section = sym["st_shndx"]
    body = objects.data(f, section)
    require(sym["st_value"] == 0 and len(body) == sym["st_size"] == len(code), "extent")
    free = set(range(len(body)))
    fields, helpers = [], []
    for (off, r), (kind, role, dest) in zip(sorted(f["relocs"][section].items()), expected, strict=True):
        require(r["r_addend"] == -4 and kind == r["r_info_type"]
                and set(range(off,off+4)) <= free, "mask")
        free.difference_update(range(off,off+4))
        ref = f["symbols"][r["r_info_sym"]]
        field = dict(offset=off, kind=kind, addend=-4, role=role, destination=hex(dest))
        if kind == 2:
            if role == "Location":
                field["location"] = location(objects, f, ref, dest, image)
            else:
                data = bytes.fromhex(objects.constant(f, ref, -4, section)["bytes"])
                require(data == image.read(dest, len(data), ".rodata") == b"duplicate key", "literal")
        else:
            require(objects.role(f, ref) == role, "call role")
            if role == "memcpy":
                import io
                from elftools.elf.elffile import ELFFile
                elf = ELFFile(io.BytesIO(image.data))
                reloc = elf.get_section_by_name(".rela.dyn")
                rel, = [r for r in reloc.iter_relocations() if r["r_offset"] == dest]
                dyn = elf.get_section(reloc["sh_link"])
                require(rel["r_info_type"] == 6 and rel["r_addend"] == 0
                        and dyn.get_symbol(rel["r_info_sym"]).name == role, "memcpy GLOB_DAT")
                field["import"] = role
            elif kind == 9:
                require(image.relative[dest] == GOT[dest], "GOT")
                field["via_got"] = hex(GOT[dest])
            if role in ("RawVec::grow_one", "L1Map::from_unique_rows", "Error::custom",
                        "::visit_u8", "Deserializer::any_inner", "SeqAccess::next_element_seed",
                        "drop pair", "drop Vec<pair>", "drop ValueA", "drop ValueB", "drop Row"):
                helpers.append(helper(objects, f, ref, GOT.get(dest, dest), image))
        fields.append(field)

    def accepts(data):
        return model.same(dict(body=body.hex(), fields=fields), data) and all(
            start + f["offset"] + 4 + struct.unpack_from("<i", data, f["offset"])[0]
            == int(f["destination"], 16) for f in fields)

    require(accepts(code), "visitor")
    require(not accepts(code[:-1]) and not accepts(code+b"\x00"), "extent control")
    for i in range(len(body)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not accepts(bad), "mutation")
    return body, dict(start=start, end=frame["end"], stride=stride, caller=hex(pc),
                      symbol=objects.names[sym.name], source_offset=source_offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      unwind=unwind(f, sym, image, frame), relocations=fields, helpers=helpers)


def inspect(directory, wide_directory, image, frames):
    regular = model.Objects(directory / "objects")
    wide = model.Objects(wide_directory / "objects")
    bodies, records = b"", []
    for start in sorted(SITES):
        objects = wide if SITES[start][2] == 160 else regular
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    return bodies, records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=4, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 4, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    body, rows = inspect(args.builds[0], args.builds[2], image, frames)
    require(inspect(args.builds[1], args.builds[3], image, frames) == (body, rows), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds per layout", digest(body))
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA bytes", len(r["unwind"]["lsda_bytes"])//2)
        for h in r["helpers"]:
            print(hex(h["start"]), h["source_length"], "/", h["target_length"],
                  "outside equal", h.get("outside", "body mismatch" if h["source_length"] == h["target_length"] else "extent mismatch"))
    print("PASS callers, destinations, literal, CFI, LSDA, extent, all unmasked flips, all operand flips, tuple switches")


if __name__ == "__main__":
    main()
