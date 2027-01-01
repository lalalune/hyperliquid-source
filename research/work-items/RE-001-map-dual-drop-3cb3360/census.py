"""RE-001 #3906. Check a complete L1Map constructor and both element strides."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-001-map-row-variants-3cbae00")
spec = importlib.util.spec_from_file_location("row_variants", BASE / "census.py")
rows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rows)
model, require, digest = rows.model, rows.require, rows.digest
WINDOW_PREFIX = "node115-fp-map-dual-drop-"
START = 0x3CB3360
CALLS = [0x37469B6, 0x374DE47, 0x377D1D8, 0x37824B4, 0x37B5516]
SORT = 0x43722B0


def build_delta(records, bodies_sha, census_sha):
    r, = records
    if r.get("start", START) != START or r["end"] <= START:
        raise ValueError("record does not describe START")
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    window = dict(
        id=WINDOW_PREFIX + "3cb3360", target="node115", component="foundation",
        label="L1Map construction, 208-byte pair with two vector drops (0x3cb3360)",
        start=START, end=r["end"], target_body_sha256=r["target_body_sha256"],
        source=dict(path=src, encoding="binary", offset=0, length=r["end"]-START, body_sha256=bodies_sha),
        source_kind="Independent Rust SmallMap with stand-in drop layout",
        boundary_basis="Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC, CFI and LSDA checked",
        evidence=doc, relocations=dict(path=doc, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={src: bodies_sha, doc: census_sha})


def check_sort(image, objects, f, sym, offset):
    ref = f["relocs"][sym["st_shndx"]][offset]
    callee = f["symbols"][ref["r_info_sym"]]
    if callee["st_shndx"] == "SHN_UNDEF":
        f, callee = objects.globals[callee.name]
    name = objects.names[callee.name]
    require("insertion_sort_shift_left" in name and "small_map::build::build" in name, "sort edge")
    section = callee["st_shndx"]
    body = objects.data(f, section)
    code = image.read(SORT, image.fdes[SORT]-SORT, ".text")
    require(callee["st_info"]["type"] == "STT_FUNC" and callee["st_value"] == 0 and
            callee["st_size"] == len(code) == len(body) == 256, "sort extent")
    (off, field), = f["relocs"][section].items()
    require(off == 71 and field["r_info_type"] == model.GOTPCREL and field["r_addend"] == -4 and
            f["symbols"][field["r_info_sym"]].name == "memcpy", "copy operand")
    slot = 0x64DF508
    require(body[:off] == code[:off] and body[off+4:] == code[off+4:] and
            SORT + off + 4 + struct.unpack_from("<i", code, off)[0] == slot, "sort or slot")
    with Path("artifacts/node/115/hl-node").open("rb") as binary:
        elf = model.ELFFile(binary)
        dyn = elf.get_section_by_name(".rela.dyn")
        entry, = [e for e in dyn.iter_relocations() if e["r_offset"] == slot]
        require(entry["r_info_type"] == 6 and entry["r_addend"] == 0 and
                elf.get_section(dyn["sh_link"]).get_symbol(entry["r_info_sym"]).name == "memcpy", "GLOB_DAT")
    return dict(start=hex(SORT), symbol=name, source_sha256=digest(body), target_sha256=digest(code),
                slot=hex(slot), memcpy_operand=off, raw_equal=sum(a == b for a, b in zip(body, code)))


def check_cleanup(image, objects, f, sym, field, address, expected):
    ref = f["relocs"][sym["st_shndx"]][field["offset"]]
    callee = f["symbols"][ref["r_info_sym"]]
    if callee["st_shndx"] == "SHN_UNDEF":
        f, callee = objects.globals[callee.name]
    section = callee["st_shndx"]
    body = objects.data(f, section)
    code = image.read(address, image.fdes[address]-address, ".text")
    require(callee["st_info"]["type"] == "STT_FUNC" and callee["st_value"] == 0 and
            callee["st_size"] == len(code) == len(body), "cleanup extent")
    fields = []
    for off, r in sorted(f["relocs"][section].items()):
        role = objects.role(f, f["symbols"][r["r_info_sym"]])
        kind = r["r_info_type"]
        require(kind == (9 if role == "sdallocx" else 4) and r["r_addend"] == -4, "cleanup field")
        if kind == 9:
            require(address + off + 4 + struct.unpack_from("<i", code, off)[0] == 0x64DF4A0, "free slot")
        fields.append(dict(offset=off, kind=kind, role=role, addend=-4))
    require(model.match(dict(body=body.hex(), fields=fields), code, address, image) == expected, "cleanup")
    return dict(start=hex(address), symbol=objects.names[callee.name], source_sha256=digest(body),
                target_sha256=digest(code), fields=fields, edges=expected, length=len(code),
                raw_equal=sum(a == b for a, b in zip(body, code)))


def inspect(directory, image, frame):
    objects = model.Objects(directory / "objects")
    code = image.read(START, frame["end"]-START, ".text")
    for pc in CALLS:
        require(image.read(pc, 5, ".text") == b"\xe8" + struct.pack("<i", START-pc-5), "caller")
    builders = [m for m in objects.functions() if m["role"] == "build"]
    builder, = [m for m in builders if model.same(m, code)]
    body = bytes.fromhex(builder["body"])
    f, sym = rows.function(objects, body)
    name = objects.names[sym.name]
    require(name == "small_map::build::build::<u64, pairs::Value<[u64; 4: usize]>>", "model")
    other, = [m for m in builders if m is not builder]
    alternate = bytes.fromhex(other["body"])
    require(not model.same(other, code) and len(alternate) == 513, "24-byte control")
    dealloc = ("sdallocx", 0x635DE30)
    resume = ("_Unwind_Resume", 0x63F0A50)
    cleanup = ("panic_in_cleanup", 0x1680CAB)
    long_sort = ("driftsort_main", 0x36E5D30)
    expected = [dealloc, ("BTreeMap::from_iter", 0x3881260), dealloc, ("VecDeque::shrink_to", 0x4564D10),
                ("insertion_sort_shift_left", SORT), long_sort, ("drop Vec<pair>", 0x3CF4040), resume,
                ("drop VecDeque", 0x3CF9D20), resume, cleanup]
    slots = {dealloc: 0x64DF4A0, cleanup: 0x64DF4C0, long_sort: 0x64E8230}
    fields = builder["fields"]
    want = [slots.get(edge, edge[1]) for edge in expected]
    require([r["kind"] for r in fields] == [9 if edge in slots else 4 for edge in expected], "kind")

    def accepts(candidate):
        return model.match(builder, candidate, START, image) == expected and [
            START + r["offset"] + 4 + struct.unpack_from("<i", candidate, r["offset"])[0]
            for r in fields] == want

    require(accepts(code) and not accepts(code[:-1]) and not accepts(code+b"\xcc"), "extent or operands")
    free = set(range(len(code)))
    for field, dest in zip(fields, want):
        off = field["offset"]
        require(field["addend"] == -4 and set(range(off, off+4)) <= free, "mask")
        free.difference_update(range(off, off+4))
        field["destination"] = hex(dest)
        if field["kind"] == model.GOTPCREL:
            field["via_got"] = hex(image.relative[dest])
    for off in range(len(code)):
        bad = bytearray(code)
        bad[off] ^= 1
        require(not accepts(bad), "accepted mutation")
    check = check_sort(image, objects, f, sym, fields[4]["offset"])
    drops = [check_cleanup(image, objects, f, sym, fields[6], 0x3CF4040, [dealloc, dealloc]),
             check_cleanup(image, objects, f, sym, fields[8], 0x3CF9D20,
                           [("VecDeque::drop", 0x458B600), dealloc, dealloc, resume])]
    return body, dict(source_offset=0, cleanup_checks=drops, start=START, end=frame["end"], symbol=name, callers=list(map(hex, CALLS)),
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(a == b for a, b in zip(code, body)), outside=len(free),
                      alternate_sha256=digest(alternate), alternate_length=len(alternate),
                      insertion_check=check, unwind=rows.unwind(f, sym, image, frame), relocations=fields)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frame, = [f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] == START]
    body, row = inspect(args.builds[0], image, frame)
    require(inspect(args.builds[1], image, frame) == (body, row), "build drift")
    doc = dict(target_sha256=model.SHA, records=[row])
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    print(hex(START), hex(frame["end"]), "raw", row["raw_equal"], "/", len(body),
          "outside fields equal", row["outside"], "LSDA bytes", len(row["unwind"]["lsda_bytes"])//2)
    print("PASS callers, destinations, CFI, LSDA, extent, low bit flipped at every byte, 24-byte control rejected")
    for drop in row["cleanup_checks"]:
        print("cleanup", drop["start"], "raw", drop["raw_equal"], "/", drop["length"])
    print("short sort", hex(SORT), "raw", row["insertion_check"]["raw_equal"], "/ 256, memcpy via 0x64df508")


if __name__ == "__main__":
    main()
