"""RE-001 #3906. Compare complete node #115 MessagePack sequence visitors."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-002-node115-elf-json-small-map"
spec = importlib.util.spec_from_file_location("map_model", BASE / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
require, digest = model.require, model.digest
WINDOW_PREFIX = "node115-fp-map-evm-state-"
MALLOC = (9, "_rjem_malloc", 0x64df480)
FAIL = (9, "handle_error", 0x64df498)
GROW = (9, "RawVec::grow_one", 0x64e6638)
BUILD = (4, "L1Map::from_unique_rows", 0x3cbf7f0)
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
DUP = (2, "duplicate key", 0x79dce8)
ERROR = (4, "Error::custom", 0x30466c0)
RESUME = (4, "_Unwind_Resume", 0x63f0a50)
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64e6638: 0x43bbe90,
       0x64df4a0: 0x635de30, 0x64df520: 0x1681da0}
SITES = {
    0x3780030: (0x33670f8, "Copied", [
        MALLOC, FAIL, (4, "::visit_u8", 0x380d270), GROW, BUILD, FREE, DUP, ERROR,
        (2, "Location", 0x6473f88), (9, "panic_const_add_overflow", 0x64df520), FREE, RESUME]),
    0x378eb40: (0x3366de3, "ReadRefReader", [
        MALLOC, (4, "Deserializer::any_inner", 0x32ca1e0), GROW, BUILD, FREE, DUP, ERROR,
        FAIL, FREE, RESUME]),
}


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    if any(len(s) != 64 or any(c not in "0123456789abcdef" for c in s) for s in (bodies_sha, census_sha)):
        raise ValueError("evidence sha256 must be 64 hex chars")
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        label = "L1Map MessagePack sequence visitor, " + SITES[start][1]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            label=f"{label}, {r['stride']}-byte pair layout ({start:#x})",
            start=start, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["end"]-start, body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust P06 L1Map visitor with stand-in time layout",
            boundary_basis="Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA checked",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def unwind(f, symbol, image, frame):
    section = f["elf"].get_section_by_name
    offset, = [r["r_offset"] for r in section(".rela.eh_frame").iter_relocations()
               if f["symbols"][r["r_info_sym"]]["st_shndx"] == symbol["st_shndx"]]
    data = section(".eh_frame").data()
    size = struct.unpack_from("<I", data, offset-8)[0] + 4
    src = data[offset-8:offset-8+size]
    dst = image.read(frame["fde"], size, ".eh_frame")
    # Skip CIE delta, start and LSDA pointer only.
    require(src[16] == 4 and src[:4]+src[12:17]+src[21:] == dst[:4]+dst[12:17]+dst[21:], "CFI")
    name = ".gcc_except_table." + symbol.name
    lsda = section(name).data()
    require(not section(".rela" + name) and
            image.read(frame["lsda"], len(lsda), ".gcc_except_table") == lsda, "LSDA")
    return dict(frame, cfi=src[21:].hex(), lsda_bytes=lsda.hex())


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
    if address in (0x32ca1e0, 0x3cbf7f0):
        require(len(body) != len(target), "recheck helper")
        return row
    fields = []
    for off, r in sorted(unit["relocs"][sec].items()):
        require(r["r_addend"] == -4 and r["r_info_type"] in (2, 4, 9)
                and 0 <= off <= len(body)-4, "helper field")
        fields.append(dict(offset=off, kind=r["r_info_type"],
                           destination=hex(address+off+4+struct.unpack_from("<i", target, off)[0])))
    require(model.same(dict(body=body.hex(), fields=fields), target), "helper body")
    return dict(row, fields=fields, raw_equal=sum(x == y for x, y in zip(body, target)),
                outside=len(body)-4*len(fields))


def location(objects, unit, ref, address, image):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    n, at = ref["st_shndx"], ref["st_value"]
    obj = objects.data(unit, n)[at:at+24]
    target = image.read(address, 24)
    require(obj[16:] == target[16:] == struct.pack("<II", 1096, 17), "overflow location")
    rel = unit["relocs"][n][at]
    path = unit["symbols"][rel["r_info_sym"]]
    start = path["st_value"] + rel["r_addend"]
    source = objects.data(unit, path["st_shndx"])[start:start+int.from_bytes(obj[8:16], "little")]
    captured = image.read(image.relative[address], int.from_bytes(target[8:16], "little"))
    suffix = b"/src/de/value.rs"
    require(source.endswith(suffix) and captured.endswith(suffix) and b"serde_core" in source
            and b"serde_core" in captured, "location paths")
    return dict(suffix=suffix.decode(), line=1096, column=17)


def compare(objects, image, frame, source_offset):
    start = frame["start"]
    pc, reader, expected = SITES[start]
    code = image.read(start, frame["end"]-start, ".text")
    require(0x3366c00 <= pc <= image.fdes[0x3366c00]-5 and
            image.read(pc, 5) == b"\xe8"+struct.pack("<i", start-pc-5), "caller")
    (f, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and
                 "Rows<p06rows::Key, p06rows::EvmUserState>" in objects.names[s.name]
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
            if kind == 9:
                require(image.relative[dest] == GOT[dest], "GOT")
                field["via_got"] = hex(GOT[dest])
            if role in ("RawVec::grow_one", "L1Map::from_unique_rows", "Error::custom",
                        "::visit_u8", "Deserializer::any_inner"):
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
    return body, dict(start=start, end=frame["end"], stride=56, caller=hex(pc),
                      symbol=objects.names[sym.name], source_offset=source_offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      unwind=unwind(f, sym, image, frame), relocations=fields, helpers=helpers)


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
    for pc, addr in [(0x32ca3d6, 0x32e36c0), (0x32ca6c9, 0x313f840)]:
        require(0x32ca1e0 <= pc <= image.fdes[0x32ca1e0]-5 and
                image.read(pc, 5) == b"\xe8"+struct.pack("<i", addr-pc-5), "tuple call")
        print(hex(pc), image.read(pc, 5).hex(), "calls", hex(addr))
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
              "outside fields equal", r["outside"], "LSDA bytes", len(r["unwind"]["lsda_bytes"])//2)
    print("PASS callers, destinations, literal, CFI, LSDA, extent, all unmasked flips, 22 shifted fields")


if __name__ == "__main__":
    main()
