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
WINDOW_PREFIX = "node115-fp-map-row-variants-"
# Stride, incoming calls, tree, shrink, insertion sort, long sort slot and address.
SITES = {
    0x3CBAE00: (56, [0x375FE6D, 0x376560A, 0x37837AF, 0x37B0A0D, 0x37B2459],
                0x388BF90, 0x4564770, 0x436D300, 0x64E8560, 0x36FC3F0),
    0x3CB81C0: (72, [0x372D947, 0x373C423, 0x3767C7A, 0x3772A0D, 0x37B9171],
                0x3882C30, 0x45641B0, 0x43716A0, 0x64E81F8, 0x36EE5B0),
    0x3CB67F0: (40, [0x3746725, 0x3754A3B, 0x37A606B, 0x37ADA2B, 0x37ADD1B],
                0x3893270, 0x45663C0, 0x43721F0, 0x64E8458, 0x36E7630),
}


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        if r.get("stride") not in {v[0] for v in SITES.values()}:
            raise ValueError('unknown pair stride: %r' % (r.get("stride"),))
        label = "L1Map construction with " + ("u64 key" if r["stride"] == 40 else "tagged key")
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


def sort_body(objects, f, sym, offset):
    ref = f["relocs"][sym["st_shndx"]][offset]
    require(ref["r_info_type"] == model.PLT32 and ref["r_addend"] == -4, "sort edge")
    callee = f["symbols"][ref["r_info_sym"]]
    if callee["st_shndx"] == "SHN_UNDEF":
        f, callee = objects.globals[callee.name]
    name = objects.names[callee.name]
    require("insertion_sort_shift_left" in name and "small_map::build::build" in name, "sort symbol")
    section = callee["st_shndx"]
    body = objects.data(f, section)
    require(callee["st_info"]["type"] == "STT_FUNC" and callee["st_value"] == 0 and
            callee["st_size"] == len(body) and not f["relocs"].get(section), "sort section")
    return body


def function(objects, body):
    (f, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] == len(body)
                 and s["st_value"] == 0 and objects.data(f, s["st_shndx"]) == body]
    return f, sym


def compare(objects, control, builders, image, frame, source_offset):
    start = frame["start"]
    stride, calls, tree, shrink, insert, slot, sort = SITES[start]
    code = image.read(start, frame["end"]-start, ".text")
    for pc in calls:
        require(image.read(pc, 5, ".text") == b"\xe8" + struct.pack("<i", start-pc-5), "caller")
    builder, = [m for m in builders if model.same(m, code)]
    body = bytes.fromhex(builder["body"])
    f, sym = function(objects, body)
    name = objects.names[sym.name]
    key = "u64" if stride == 40 else "pairs::Key"
    require(name.startswith(f"small_map::build::build::<{key},"), "constructor symbol")
    fields = builder["fields"]
    dealloc = ("sdallocx", 0x635DE30)
    cleanup = ("panic_in_cleanup", 0x1680CAB)
    resume = ("_Unwind_Resume", 0x63F0A50)
    common = [("VecDeque::shrink_to", shrink), ("insertion_sort_shift_left", insert)]
    collect = ("BTreeMap::from_iter", tree)
    long_sort = ("driftsort_main", sort)
    if stride == 56:
        expected = common + [collect, dealloc, long_sort, resume, dealloc, resume]
    elif stride == 72:
        expected = common + [collect, ("Vec::drop", 0x3DA7270), dealloc, long_sort, dealloc, resume,
                             ("drop Vec<pair>", 0x3D03EE0), cleanup, ("drop VecDeque", 0x3D06650), resume, cleanup]
    else:
        expected = [dealloc, collect, dealloc] + common + [
            long_sort, ("drop Vec<pair>", 0x3CF26E0), resume, ("drop VecDeque", 0x3CF6A10), resume, cleanup]
    slots = {dealloc: 0x64DF4A0, cleanup: 0x64DF4C0, long_sort: slot}
    destinations = [slots.get(edge, edge[1]) for edge in expected]
    require([r["kind"] for r in fields] == [9 if edge in slots else 4 for edge in expected], "kind")
    for r in fields:
        off = r["offset"]
        if stride == 40 and off == 0x78:
            require(code[off-3:off] == b"\x48\x8b\x1d" and code[0xa5:0xa7] == b"\xff\xd3", "loaded sdallocx")
            continue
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
    edge, = [r["offset"] for r in fields if r["role"] == "insertion_sort_shift_left"]
    target = image.read(insert, image.fdes[insert]-insert, ".text")
    require(sort_body(objects, f, sym, edge) == target, "short sort raw bytes")
    cf, cs = function(control, body)
    alternate = sort_body(control, cf, cs, edge)
    require((alternate == target) == (stride == 40), "control sort")
    check = dict(start=hex(insert), end=hex(image.fdes[insert]), raw_equal=len(target), sha256=digest(target),
                 alternate_length=len(alternate), alternate_sha256=digest(alternate))
    return body, dict(start=start, insertion_check=check,
                      end=frame["end"], stride=stride, callers=list(map(hex, calls)), symbol=name,
                      source_offset=source_offset, source_body_sha256=digest(body),
                      target_body_sha256=digest(code), raw_equal=sum(x == y for x, y in zip(code, body)),
                      outside=len(free), unwind=unwind(f, sym, image, frame),
                      relocations=fields)


def inspect(directory, image, frames, control):
    objects = model.Objects(directory / "objects")
    builders = [m for m in objects.functions() if m["role"] == "build"]
    bodies, records = b"", []
    for start in SITES:
        body, row = compare(objects, control, builders, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    return bodies, records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("control", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in SITES}
    control = model.Objects(args.control / "objects")
    body, rows = inspect(args.builds[0], image, frames, control)
    require(inspect(args.builds[1], image, frames, control) == (body, rows), "build drift")
    print("PASS bool control reproduces constructor bytes but fails both tagged sorts")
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
        print("callee", helper["start"], "raw equal", helper["raw_equal"], "control size", helper["alternate_length"])
    print("PASS 15 caller checks, CFI, LSDA, short and long extents, all unmasked flips and",
          sum(len(r["relocations"]) for r in rows), "shifted fields")


if __name__ == "__main__":
    main()
