"""RE-001 #3906. Map cleanup. Comparator adapted from RE-001-engine-cleanup-38f92a0."""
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
WINDOW_PREFIX = "node115-core-map-cleanup-"
START, PAIR = 0x38f67e0, 0x38fc6c0
DROP = "core::ptr::drop_in_place::<"
TREE = "alloc::collections::btree::map::BTreeMap"
ITER = "alloc::collections::btree::map::IntoIter"
MAP = "state::l1_map::L1Map"
NEST = f"u8, {TREE}<u64, [u32; 3: usize]>"
KEY = "[u32; 4: usize], ()"
FREE, RESUME = visitor.FREE, visitor.RESUME
PANIC = (9, "core::panicking::panic_in_cleanup", 0x64df4c0)
HASH = [(2, "Location", 0x647a820), (2, "Location", 0x647a910),
        (9, "core::panicking::panic_const::panic_const_add_overflow", 0x64df520)]
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30, 0x64df520: 0x1681da0}


def glue(ty, address):
    return 4, DROP + ty + ">", address


def drop(ty, address):
    return 4, f"<{ty} as core::ops::drop::Drop>::drop", address


def dying(types, address):
    return 4, f"<{ITER}<{types}>>::dying_next", address


FIRST = drop(f"{TREE}<{KEY}>", 0x39340c0)
NEXT = dying("u64, u64", 0x3908620)
OPTION = glue("core::option::Option<state::Pair>", PAIR)
HOUSE = 0x38fb820
NAME = 0x38fd330
TIER = f"i32, (alloc::string::String, {MAP}<u64, [u64; 4: usize]>, u64)"
USERS = glue("state::Users", 0x38fac80)
ORACLE = glue("state::Oracle", 0x38fa700)
STATE = glue("state::State", START)
CAPS = drop(f"{TREE}<u32, u32>", 0x38fea90)
RATIO = glue(f"{MAP}<{KEY}>", 0x38eed10)
SITES = {
    START: (DROP + "state::State>", [
        FREE, FREE, FIRST, FREE, FREE,
        drop(f"alloc::collections::vec_deque::VecDeque<({NEST})>", 0x4590c70),
        FREE, NEXT, FIRST, FREE, dying("u32, u32", 0x390d330), drop(f"{ITER}<{NEST}>", 0x393fa50),
        FREE, FREE, FREE, OPTION, FREE, FREE, *HASH, *HASH,
        FREE, glue(f"{MAP}<{NEST}>", 0x38ff550), FREE,
        glue("indexmap::map::IndexMap<u64, [u64; 3: usize]>", 0x38ff660),
        PANIC, FREE, RESUME, FREE, OPTION,
        glue("indexmap::map::IndexMap<u64, [u64; 4: usize]>", 0x38eaf30),
        glue(f"{MAP}<{KEY}>", 0x38eed10), drop(f"{TREE}<u32, u32>", 0x38fea90), RESUME, PANIC]),
    PAIR: (OPTION[1], [
        FREE, dying("[u8; 20: usize], u16", 0x390e8f0), FREE, NEXT,
        glue(f"{MAP}<u64, u64>", 0x38ff4b0), RESUME, PANIC]),
    HOUSE: (DROP + "state::House>", [
        FREE, FREE, drop(f"alloc::collections::vec_deque::VecDeque<({TIER})>", 0x458ea60),
        FREE, drop(f"{ITER}<{TIER}>", 0x393dd50), FREE, USERS, ORACLE, FREE,
        dying("u64, [u64; 2: usize]", 0x390e190), dying("u32, u32", 0x390d330),
        FIRST, FREE, FIRST, FREE, FIRST, FREE, STATE, FREE, FREE, USERS, ORACLE,
        glue(f"{MAP}<u64, [u64; 2: usize]>", 0x38ec390), CAPS, RATIO, RATIO, RATIO,
        STATE, RESUME, PANIC]),
    NAME: (DROP + "state::Name>", [
        FREE, drop(f"alloc::collections::vec_deque::VecDeque<({NEST})>", 0x4590c70),
        FREE, drop(f"{ITER}<{NEST}>", 0x393fa50), FREE, RESUME])
}


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        if row["end"] <= start:
            raise ValueError("inverted window range")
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
    if start == HOUSE:
        owner, end = 0x38b3f90, 0x38b4546
        sites = {0x38b433c: "4889dfe80b5a0400488dbb00020000"}
        require(image.read(0x38b4341, 16).hex() == "be100700004889df31d2ff154fb1c202", "box free")
    elif start == NAME:
        owner, end = 0x38f1740, 0x38f180d
        sites = {0x38f17d0: "488b4c2418488d3c8948c1e7044801c7"}
    elif start == START:
        owner, end = 0x38fb820, 0x38fbbe5
        sites = {0x38fbb10: "4881c3780300004889df4883c4605b415c415d415e415f",
                 0x38fbbd2: "4881c3780300004889df"}
    else:
        owner, end = START, 0x38f6c63
        sites = dict.fromkeys([0x38f6ac4, 0x38f6c2a], "488dbb90000000")
    require(image.fdes[owner] == end, "caller")
    calls = {}
    for pc, setup in sites.items():
        prefix = bytes.fromhex(setup)
        raw = image.read(pc-len(prefix), len(prefix)+5, ".text")
        opcode = b"\xe9" if pc == 0x38fbb10 else b"\xe8"
        require(raw == prefix + opcode + struct.pack("<i", start-pc-5), "call and argument")
        calls[hex(pc)] = raw.hex()
    return dict(caller=hex(owner), end=hex(end), calls=calls)


def location(objects, unit, ref, address, image):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    n, at = ref["st_shndx"], ref["st_value"]
    obj = objects.data(unit, n)[at:at+24]
    target = image.read(address, 24)
    line, col = {0x647a820: (2489, 9), 0x647a910: (169, 43)}[address]
    require(obj[16:] == target[16:] == struct.pack("<II", line, col), "Location")
    rel = unit["relocs"][n][at]
    require(rel["r_info_type"] == 1, "path relocation")
    path = unit["symbols"][rel["r_info_sym"]]
    start = path["st_value"] + rel["r_addend"]
    length = int.from_bytes(obj[8:16], "little")
    source = objects.data(unit, path["st_shndx"])[start:start+length]
    actual = image.read(image.relative[address], int.from_bytes(target[8:16], "little"))
    suffix = b"/hashbrown-0.15.2/src/raw/mod.rs"
    require(source.endswith(suffix) and actual.endswith(suffix), "hashbrown path")
    return dict(suffix=suffix.decode(), source_length=length, target_length=len(actual),
                line=line, column=col, raw=target.hex(), identical_path=source == actual)


def helper(objects, unit, ref, dest, image):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    sec = ref["st_shndx"]
    if ref["st_info"]["type"] == "STT_SECTION":
        ref, = [s for s in unit["symbols"] if s["st_shndx"] == sec
                and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    body = objects.data(unit, sec)
    target = image.read(dest, image.fdes[dest]-dest, ".text")
    require(ref["st_value"] == 0 and len(body) == ref["st_size"]
            and ref["st_info"]["type"] == "STT_FUNC", "helper symbol")
    row = dict(symbol=objects.names[ref.name], source_length=len(body), target_length=len(target),
               source_sha256=digest(body), target_sha256=digest(target))
    if len(body) != len(target):
        return row
    skip = {i+j for i in unit["relocs"][sec] for j in range(4)}
    diff = [i for i in range(len(body)) if i not in skip and body[i] != target[i]]
    if diff:
        return dict(row, mismatches=len(diff), first=diff[0])
    return visitor.helper(objects, unit, ref, dest, image)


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
            h = helper(objects, unit, ref, dest, image)
            if start == PAIR or dest in (START, 0x38ec390, 0x38ff550, 0x38ff660, 0x38eaf30, 0x38eed10, 0x38fea90):
                require("fields" in h, "expected qualified helper")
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
    require(len(code) == len(body) == sym["st_size"], "negative extent")
    offsets = sorted(unit["relocs"][sec])
    require(offsets == [r["offset"] for r in row["relocations"]], "negative relocations")
    skip = {i for off in offsets for i in range(off, off+4)}
    diffs = [i for i in range(len(body)) if i not in skip and body[i] != code[i]]
    if start == NAME:
        require(diffs == [35, 47, 56, 60, 109, 123, 198], "moved nested map")
    elif start == HOUSE:
        require(diffs == [454, 466, 473, 886], "moved tree")
    else:
        require(len(diffs) == 17, "negative drift")
    require(not model.same(dict(body=body.hex(), fields=row["relocations"]), code), "control")
    print({PAIR: "opt-level=2 pair", HOUSE: "moved tree", NAME: "moved nested map"}[start], digest(body), "unmasked differences", diffs)


def inspect(directory, image, frames):
    bodies, records = b"", []
    for start in SITES:
        objects = model.Objects(directory / ("inner" if start == PAIR else "outer") / "objects")
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    h = records[2]["helpers"][hex(START)]
    require(h["source_sha256"] == records[0]["source_body_sha256"] and
            [(f["offset"], f["destination"]) for f in h["fields"]] ==
            [(f["offset"], f["destination"]) for f in records[0]["relocations"]], "state helper")
    for dest in ("0x4590c70", "0x393fa50"):
        require(records[3]["helpers"][dest] == records[0]["helpers"][dest], "shared drop paths")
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
        check_control(b / "control", image, rows[1])
        check_control(b / "moved", image, rows[2])
        check_control(b / "moved", image, rows[3])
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
