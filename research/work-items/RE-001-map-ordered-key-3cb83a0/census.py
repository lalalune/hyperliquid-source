"""RE-001 #3906. Compare complete node #115 map constructors."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-002-node115-elf-json-small-map")
spec = importlib.util.spec_from_file_location("map_model", BASE / "replay.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
require, digest = model.require, model.digest
WINDOW_PREFIX = "node115-fp-map-ordered-key-"
# Stride, incoming calls, tree, shrink, insertion sort, long sort slot and address.
SITES = {
    0x3CB83A0: (48, [0x3746E84, 0x3760907, 0x377B564, 0x379F6A6, 0x37AF43F],
                0x38866B0, 0x4563500, 0x4372D90, 0x64E8590, 0x37026A0),
    0x3CBA470: (104, [0x37267D6, 0x376593E, 0x3770D11, 0x3776624, 0x377C84A],
                0x3886B50, 0x4566530, 0x4372600, 0x64E8368, 0x36F9440),
}


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        if r["stride"] <= 0:
            raise ValueError("pair stride must be positive")
        label = "L1Map composite-key construction"
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            label=f"{label}, {r['stride']}-byte pair layout ({start:#x})",
            start=start, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["end"]-start, body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust SmallMap with stand-in drop layouts",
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


def check_sort(objects, f, sym, image, insert):
    """Follow the actual constructor edge, even if another sort has identical instructions."""
    ref = f["relocs"][sym["st_shndx"]][377]
    require(ref["r_info_type"] == model.PLT32 and ref["r_addend"] == -4, "sort edge")
    callee = f["symbols"][ref["r_info_sym"]]
    if callee["st_shndx"] == "SHN_UNDEF":
        f, callee = objects.globals[callee.name]
    name = objects.names[callee.name]
    require("insertion_sort_shift_left" in name and "small_map::build::build<pairs::Composite" in name,
            "constructor sort symbol")
    section = callee["st_shndx"]
    body = objects.data(f, section)
    require(callee["st_info"]["type"] == "STT_FUNC" and callee["st_value"] == 0 and
            callee["st_size"] == len(body) == image.fdes[insert]-insert, "sort extent")
    (off, field), = f["relocs"][section].items()
    require(field["r_info_type"] == model.GOTPCREL and field["r_addend"] == -4 and
            f["symbols"][field["r_info_sym"]].name == "memcmp", "memcmp operand")
    target = image.read(insert, len(body), ".text")
    slot = 0x64DFB50
    with Path("artifacts/node/115/hl-node").open("rb") as binary:
        elf = model.ELFFile(binary)
        dyn = elf.get_section_by_name(".rela.dyn")
        entry, = [e for e in dyn.iter_relocations() if e["r_offset"] == slot]
        require(entry["r_info_type"] == 6 and entry["r_addend"] == 0 and
                elf.get_section(dyn["sh_link"]).get_symbol(entry["r_info_sym"]).name == "memcmp", "GLOB_DAT")

    def accepts(data):
        return (body[:off] == data[:off] and body[off+4:] == data[off+4:] and
                insert + off + 4 + struct.unpack_from("<i", data, off)[0] == slot)

    require(accepts(target), "sort body and memcmp slot")
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not accepts(bad), "sort mutation")
    return dict(start=hex(insert), end=hex(image.fdes[insert]), symbol=name,
                source_sha256=digest(body), target_sha256=digest(target), memcmp_offset=off,
                slot=hex(slot), raw_equal=sum(x == y for x, y in zip(body, target)), outside=len(body)-4)


def compare(objects, builders, image, frame, source_offset):
    start = frame["start"]
    stride, calls, tree, shrink, insert, slot, sort = SITES[start]
    code = image.read(start, frame["end"]-start, ".text")
    for pc in calls:
        require(image.read(pc, 5, ".text") == b"\xe8" + struct.pack("<i", start-pc-5), "caller")
    builder, = [m for m in builders if model.same(m, code)]
    body = bytes.fromhex(builder["body"])
    (f, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] == len(code)
                 and s["st_value"] == 0 and objects.data(f, s["st_shndx"]) == body]
    name = objects.names[sym.name]
    require(name.startswith("small_map::build::build::<pairs::Composite,"), "constructor symbol")
    fields = builder["fields"]
    dealloc = ("sdallocx", 0x635DE30)
    cleanup = ("panic_in_cleanup", 0x1680CAB)
    resume = ("_Unwind_Resume", 0x63F0A50)
    common = [("VecDeque::shrink_to", shrink), ("insertion_sort_shift_left", insert)]
    collect = ("BTreeMap::from_iter", tree)
    long_sort = ("driftsort_main", sort)
    if stride == 48:
        expected = [dealloc, collect] + common + [long_sort, dealloc, resume]
    else:
        expected = [("Vec::drop", 0x3DA77D0), dealloc, collect] + common + [
            long_sort, ("drop Vec<pair>", 0x3D05720), cleanup,
            ("drop VecDeque", 0x3D06ED0), cleanup, dealloc, resume]
    slots = {dealloc: 0x64DF4A0, cleanup: 0x64DF4C0, long_sort: slot}
    destinations = [slots.get(edge, edge[1]) for edge in expected]
    require([r["kind"] for r in fields] == [9 if edge in slots else 4 for edge in expected], "kind")
    for r in fields:
        off = r["offset"]
        require(code[off-2:off] == b"\xff\x15" if r["kind"] == 9 else code[off-1] == 0xe8, "call")

    def resolve(candidate):
        return [start + field["offset"] + 4 + struct.unpack_from("<i", candidate, field["offset"])[0]
                for field in fields]

    def accepts(candidate):
        return model.match(builder, candidate, start, image) == expected and resolve(candidate) == destinations

    require(accepts(code), "call destinations")
    free = set(range(len(code)))
    for field, dest in zip(fields, destinations):
        off = field["offset"]
        require(field["addend"] == -4 and set(range(off, off+4)) <= free, "mask")
        free.difference_update(range(off, off+4))
        field["destination"] = hex(dest)
        if field["kind"] == model.GOTPCREL:
            field["via_got"] = hex(image.relative[dest])
        shifted = bytearray(code)
        shifted[off] ^= 1
        require(not accepts(shifted), "shifted destination")
    for off in free:
        bad = bytearray(code)
        bad[off] ^= 1
        require(not accepts(bad), "unmasked mutation")
    require(not accepts(code[:-1]) and not accepts(code+b"\xcc"), "extent")
    if stride == 48:
        control, = [m for m in builders if m is not builder and len(m["body"]) == 2*len(body)]
        alternate = bytes.fromhex(control["body"])
        require(not model.same(control, code) and alternate[:47] == code[:47] and alternate[47] == 0x44 and code[47] == 0x4e,
                "plain tuple negative")
        check = dict(tuple_sha256=digest(alternate), first_difference=47)
    else:
        twin = 0x3CBBB20
        other = image.read(twin, image.fdes[twin]-twin, ".text")
        alternate = model.match(builder, other, twin, image)
        require(alternate and alternate != expected and alternate[0] == ("Vec::drop", 0x3DA3970),
                "different twin binding")
        check = dict(uncredited=hex(twin), sha256=digest(other), edges=alternate)
    return body, dict(start=start, insertion_check=check_sort(objects, f, sym, image, insert),
                      control=check, end=frame["end"], stride=stride, callers=list(map(hex, calls)), symbol=name,
                      source_offset=source_offset, source_body_sha256=digest(body),
                      target_body_sha256=digest(code), raw_equal=sum(x == y for x, y in zip(code, body)),
                      outside=len(free), unwind=unwind(f, sym, image, frame),
                      relocations=fields)


def inspect(directory, image, frames):
    objects = model.Objects(directory / "objects")
    builders = [m for m in objects.functions() if m["role"] == "build"]
    bodies, records = b"", []
    for start in SITES:
        body, row = compare(objects, builders, image, frames[start], len(bodies))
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
    print("PASS same-size tuple rejected, twin with differing calls excluded")
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA bytes", len(r["unwind"]["lsda_bytes"])//2)
        helper = r["insertion_check"]
        print("callee check", helper["start"], "raw", helper["raw_equal"], "outside", helper["outside"],
              "memcmp slot", helper["slot"], "all single-byte flips rejected")
    print("PASS 10 caller checks, CFI, LSDA, short and long extents, all unmasked flips and",
          sum(len(r["relocations"]) for r in rows), "shifted fields")


if __name__ == "__main__":
    main()
