"""RE-001 #3906. Compare complete node #115 map constructors."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
def load(packet):
    path = Path("research/work-items") / packet / "census.py"
    spec = importlib.util.spec_from_file_location("helpers", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ordered = load("RE-001-map-ordered-key-3cb83a0")
rows = load("RE-001-map-row-variants-3cbae00")
model, digest, require = rows.model, rows.digest, rows.require
WINDOW_PREFIX = "node115-fp-map-key-order-"
# Row size, five callers, collect, shrink, insertion, long sort slot and resolved VA.
SITES = {
    0x3CB2780: (64, [0x3734E41, 0x3752F7A, 0x377A55B, 0x37A8B05, 0x37B3B07],
                0x387F370, 0x4568FE0, 0x43733A0, 0x64E8470, 0x3702B10),
    0x3CB9CD0: (32, [0x372DFCD, 0x3760C13, 0x37816D4, 0x3786476, 0x3799C42],
                0x387B030, 0x456AAD0, 0x4370B40, 0x64E8308, 0x36F4870),
    0x3CBBB20: (104, [0x373C792, 0x3751809, 0x376980E, 0x37923B4, 0x37B68F9],
                0x3892EE0, 0x4565B40, 0x43752E0, 0x64E8248, 0x36F05A0),
}
KEYS = {64: "Limbs", 32: "Tag", 104: "Composite"}


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        if r["stride"] not in KEYS:
            raise ValueError("unknown pair stride %r" % (r["stride"],))
        label = "L1Map construction with " + KEYS[r["stride"]] + " key model"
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


def function(objects, key, value=""):
    prefix = "small_map::build::build::<" + key + ", " + value
    result, = [(f, s) for f in objects.files for s in f["symbols"]
               if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] > 0
               and objects.names[s.name].startswith(prefix)]
    return result


def builder_model(objects, f, sym):
    section = sym["st_shndx"]
    body = objects.data(f, section)
    require(sym["st_value"] == 0 and sym["st_size"] == len(body), "constructor extent")
    fields = []
    for off, r in sorted(f["relocs"][section].items()):
        ref = f["symbols"][r["r_info_sym"]]
        fields.append(dict(offset=off, kind=r["r_info_type"], addend=r["r_addend"],
                           role=objects.role(f, ref)))
    return dict(body=body.hex(), fields=fields)


def drop_gap(objects, f, sym, off, image, address):
    edge = f["relocs"][sym["st_shndx"]][off]
    callee = f["symbols"][edge["r_info_sym"]]
    if callee["st_shndx"] == "SHN_UNDEF":
        f, callee = objects.globals[callee.name]
    size = callee["st_size"]
    src = objects.data(f, callee["st_shndx"])
    code = image.read(address, image.fdes[address]-address, ".text")
    require(size == len(src) and size != len(code), "unresolved drop extent")
    return dict(address=hex(address), source_length=size, source_sha256=digest(src),
                target_length=len(code), target_sha256=digest(code))


def compare(objects, image, frame, source_offset):
    start = frame["start"]
    stride, calls, tree, shrink, insert, slot, sort = SITES[start]
    code = image.read(start, frame["end"]-start, ".text")
    for pc in calls:
        require(image.read(pc, 5, ".text") == b"\xe8" + struct.pack("<i", start-pc-5), "caller")
    f, sym = function(objects, "pairs::" + KEYS[stride])
    name = objects.names[sym.name]
    builder = builder_model(objects, f, sym)
    body = bytes.fromhex(builder["body"])
    fields = builder["fields"]
    dealloc = ("sdallocx", 0x635DE30)
    cleanup = ("panic_in_cleanup", 0x1680CAB)
    resume = ("_Unwind_Resume", 0x63F0A50)
    common = [("VecDeque::shrink_to", shrink), ("insertion_sort_shift_left", insert)]
    collect = ("BTreeMap::from_iter", tree)
    long_sort = ("driftsort_main", sort)
    if stride == 32:
        expected = common + [("Vec::drop", 0x3DA3F60), dealloc, collect, long_sort,
                             ("drop Vec<pair>", 0x3CFDEF0), cleanup, dealloc, resume,
                             ("drop VecDeque", 0x3CFC8C0), resume, cleanup]
    elif stride == 64:
        expected = [dealloc, collect] + common + [long_sort, dealloc, resume]
    else:
        expected = [("Vec::drop", 0x3DA3970), dealloc, collect] + common + [
            long_sort, ("drop Vec<pair>", 0x3D030E0), cleanup,
            ("drop VecDeque", 0x3D04FB0), cleanup, dealloc, resume]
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
    check = {}
    if stride == 104:
        insertion = ordered.check_sort(objects, f, sym, image, insert)
        twin = 0x3CBA470
        other = image.read(twin, image.fdes[twin]-twin, ".text")
        alternate = model.match(builder, other, twin, image)
        require(alternate and alternate != expected and alternate[0] == ("Vec::drop", 0x3DA77D0),
                "different twin binding")
        check = dict(uncredited=hex(twin), sha256=digest(other), edges=alternate,
                     drop_gap=drop_gap(objects, f, sym, 153, image, 0x3DA3970))
    else:
        offset = 358 if stride == 64 else 168
        short = rows.sort_body(objects, f, sym, offset)
        target = image.read(insert, image.fdes[insert]-insert, ".text")
        require(short == target, "raw sort")
        insertion = dict(start=hex(insert), end=hex(image.fdes[insert]), source_sha256=digest(short),
                         target_sha256=digest(target), raw_equal=len(short), outside=len(short))
        if stride == 64:
            af, asym = function(objects, "[u64; 4: usize]", "[u64; 4: usize]")
            array = builder_model(objects, af, asym)
            require(array["body"] == builder["body"] and model.match(array, code, start, image) == expected,
                    "indistinguishable array constructor")
            alt = rows.sort_body(objects, af, asym, offset)
            require(len(alt) == 364 and alt != target, "array sort control")
            check = dict(array_sort_length=len(alt), array_sort_sha256=digest(alt))
        else:
            check = dict(drop_gap=drop_gap(objects, f, sym, 274, image, 0x3DA3F60))
    return body, dict(start=start, insertion_check=insertion,
                      control=check, end=frame["end"], stride=stride, callers=list(map(hex, calls)), symbol=name,
                      source_offset=source_offset, source_body_sha256=digest(body),
                      target_body_sha256=digest(code), raw_equal=sum(x == y for x, y in zip(code, body)),
                      outside=len(free), unwind=rows.unwind(f, sym, image, frame),
                      relocations=fields)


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
    print("PASS array sort rejected and differing twin bindings excluded")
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
              "memcmp slot", helper.get("slot", "none"))
    print("PASS 15 caller checks, CFI, LSDA, short and long extents, all unmasked flips and",
          sum(len(r["relocations"]) for r in rows), "shifted fields")


if __name__ == "__main__":
    main()
