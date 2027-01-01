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
WINDOW_PREFIX = "node115-fp-map-bulk-drop-"
# Stride, direct caller PCs, pair/Vec drop, tree collect, shrink, insertion
# sort, long sort GOT and destination, unwind Vec and VecDeque drops.
SITES = {
    0x3CB2D50: (112, [0x3734954, 0x37641A2, 0x3784546, 0x379C2CE, 0x379CCC3],
                0x3D828B0, 0x3885E90, 0x4562270, 0x436FE60, 0x64E84E0, 0x36EB250, 0x3CF2840, 0x3CF6E90),
    0x3CB3940: (40, [0x373CD0C, 0x37646EC, 0x377A262, 0x3785481, 0x37A8CFA],
                0x3DA3C10, 0x388B130, 0x4567820, 0x436DF40, 0x64E81B0, 0x36F3160, 0x3CF3DA0, 0x3CF95C0),
    0x3CB53F0: (208, [0x3732F82, 0x37602D5, 0x378C16F, 0x37A48E0, 0x37A6389],
                0x3D93B70, 0x3893770, 0x4564A30, 0x4373E30, 0x64E84B8, 0x36E3E40, 0x3D14800, 0x3CF0320),
    0x3CB6F00: (104, [0x37391B2, 0x373F8CC, 0x379B542, 0x37A52D3, 0x37A761E],
                0x3D86960, 0x3885680, 0x4569F90, 0x43736F0, 0x64E83B8, 0x36F33A0, 0x3CFA6E0, 0x3CFE510),
    0x3CBAA40: (168, [0x3742356, 0x37666C2, 0x377E244, 0x378BC32, 0x37AEE36],
                0x3D94E40, 0x3891810, 0x45648C0, 0x436C900, 0x64E8328, 0x36FAB00, 0x3CED410, 0x3CF1E40),
}
def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        if start not in SITES and start != VISITOR:
            raise ValueError("unknown bulk-drop site %#x" % start)
        if start in (0x3CB6F00, VISITOR):  # Existing registrations, see README.
            continue
        label = "L1Map JSON sequence visitor" if start == VISITOR else "L1Map bulk construction"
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


def compare(objects, builders, image, frame, source_offset):
    start = frame["start"]
    stride, calls, drop, tree, shrink, insert, slot, sort, vec, ring = SITES[start]
    code = image.read(start, frame["end"]-start, ".text")
    for pc in calls:
        require(image.read(pc, 5, ".text") == b"\xe8" + struct.pack("<i", start-pc-5), "caller")
    builder, = [m for m in builders if model.same(m, code)]
    body = bytes.fromhex(builder["body"])
    (f, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] == len(code)
                 and s["st_value"] == 0 and objects.data(f, s["st_shndx"]) == body]
    name = objects.names[sym.name]
    require(name.startswith("small_map::build::build::<"), "constructor symbol")
    fields = builder["fields"]
    dealloc = ("sdallocx", 0x635DE30)
    cleanup = ("panic_in_cleanup", 0x1680CAB)
    resume = ("_Unwind_Resume", 0x63F0A50)
    common = [("VecDeque::shrink_to", shrink), ("insertion_sort_shift_left", insert)]
    collect = ("BTreeMap::from_iter", tree)
    long_sort = ("driftsort_main", sort)
    unwind_vec, unwind_ring = ("drop Vec<pair>", vec), ("drop VecDeque", ring)
    if stride == 40:
        expected = common + [("Vec::drop", drop), dealloc, collect, long_sort, unwind_vec,
                             resume, dealloc, resume, unwind_ring, resume]
    else:
        pair = ("drop pair", drop)
        expected = [pair, collect, dealloc] + common + [long_sort, unwind_vec, cleanup, unwind_ring,
                                                    cleanup, pair, dealloc, resume, cleanup]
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
    return body, dict(start=start, end=frame["end"], stride=stride, callers=list(map(hex, calls)), symbol=name,
                      source_offset=source_offset, source_body_sha256=digest(body),
                      target_body_sha256=digest(code), raw_equal=sum(x == y for x, y in zip(code, body)),
                      outside=len(free), unwind=unwind(f, sym, image, frame),
                      relocations=fields)


VISITOR = 0x37AECB0


def compare_visitor(objects, image, frame, source_offset):
    """Check the incoming JSON edge on the 168-byte constructor."""
    from io import BytesIO
    from elftools.elf.elffile import ELFFile

    pc = 0x3C92C81
    require(image.read(pc, 5, ".text") == b"\xe8" + struct.pack("<i", VISITOR-pc-5), "reader")
    code = image.read(VISITOR, frame["end"]-VISITOR, ".text")
    visitor, = [m for m in objects.functions() if m["role"] == "MapVisitor::visit_seq"
                and model.same(m, code)]
    body = bytes.fromhex(visitor["body"])
    (f, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] == len(code)
                 and s["st_value"] == 0 and objects.data(f, s["st_shndx"]) == body]
    elf = ELFFile(BytesIO(image.data))
    rela = elf.get_section_by_name(".rela.dyn")
    imp, = [r for r in rela.iter_relocations() if r["r_offset"] == 0x64DF508]
    require(imp["r_info_type"] == 6 and imp["r_addend"] == 0 and
            elf.get_section(rela["sh_link"]).get_symbol(imp["r_info_sym"]).name == "memcpy", "import")
    # Roles, operand destinations, and resolved GOT symbols/addresses.
    bindings = [
        ("memcpy", 0x64DF508, "memcpy"),
        ("SeqAccess::next_element_seed", 0x3F654D0, None),
        ("RawVec::grow_one", 0x64E64E0, 0x43BC280),
        ("drop pair", 0x3D94E40, None),
        ("sdallocx", 0x64DF4A0, 0x635DE30),
        ("build", 0x3CBAA40, None),
        (None, 0x79DCE8, None),
        ("Error::custom", 0x46F3240, None),
        ("drop pair", 0x36E0490, None),
        ("panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
        ("drop pair", 0x3D94E40, None),
        ("sdallocx", 0x64DF4A0, 0x635DE30),
        ("_Unwind_Resume", 0x63F0A50, None),
        ("panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
        ("drop Vec<pair>", 0x36CD590, None),
        ("_Unwind_Resume", 0x63F0A50, None),
        ("panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
    ]
    fields = visitor["fields"]
    free = set(range(len(code)))
    drops = {}
    for field, (role, dest, got) in zip(fields, bindings, strict=True):
        off = field["offset"]
        require(field.get("role") == role and field["addend"] == -4 and
                set(range(off, off+4)) <= free, "field")
        free.difference_update(range(off, off+4))
        field["destination"] = hex(dest)
        if got is not None:
            opcode = b"\x4c\x8b\x35" if role == "memcpy" else b"\xff\x15"
            require(field["kind"] == 9 and code[off-len(opcode):off] == opcode, "GOT operand")
            if role == "memcpy":
                field["import"] = got
            else:
                require(image.relative[dest] == got and got in image.fdes, "GOT binding")
                field["via_got"] = hex(got)
        elif role is None:
            require(field["kind"] == 2 and bytes.fromhex(field["bytes"]) ==
                    image.read(dest, 13, ".rodata") == b"duplicate key", "literal")
        else:
            require(field["kind"] == 4 and code[off-1] == 0xe8 and
                    (dest in image.fdes or role == "_Unwind_Resume"), "direct call")
        if role == "drop pair":
            ref = f["relocs"][sym["st_shndx"]][off]
            name = objects.name(f, f["symbols"][ref["r_info_sym"]])
            require(drops.setdefault(name, dest) == dest, "inconsistent drop")
            field["source_symbol"] = name
    require(len(drops) == 2 and len(set(drops.values())) == 2, "distinct drop copies")

    def accepts(candidate):
        return model.same(visitor, candidate) and all(
            VISITOR + r["offset"] + 4 + struct.unpack_from("<i", candidate, r["offset"])[0] == dest
            for r, (_, dest, _) in zip(fields, bindings, strict=True))

    require(accepts(code) and not accepts(code[:-1]) and not accepts(code+b"\xcc"), "visitor")
    for offset in free.union(r["offset"] for r in fields):
        bad = bytearray(code)
        bad[offset] ^= 1
        require(not accepts(bad), "visitor mutation")
    return body, dict(start=VISITOR, end=frame["end"], stride=168, callers=[hex(pc)],
                      symbol=objects.names[sym.name], source_offset=source_offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(code, body)), outside=len(free),
                      unwind=unwind(f, sym, image, frame), relocations=fields)


def inspect(directory, image, frames):
    objects = model.Objects(directory / "objects")
    builders = [m for m in objects.functions() if m["role"] == "build"]
    bodies, records = b"", []
    for start in SITES:
        body, row = compare(objects, builders, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    body, row = compare_visitor(objects, image, frames[VISITOR], len(bodies))
    return bodies + body, records + [row]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in (*SITES, VISITOR)}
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
    print("PASS 26 caller checks, CFI, LSDA, short and long extents, all unmasked flips and",
          sum(len(r["relocations"]) for r in rows), "shifted fields")


if __name__ == "__main__":
    main()
