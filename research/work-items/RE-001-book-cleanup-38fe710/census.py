"""RE-001 #3906. Book cleanup. Comparator adapted from RE-001-record-cleanup-38f7260."""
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
WINDOW_PREFIX = "node115-core-book-cleanup-"
FIRST, SECOND = 0x38fe710, 0x38fe7b0
DROP = "core::ptr::drop_in_place::<"
TREE = (4, "<alloc::collections::btree::map::BTreeMap<u64, ()> as core::ops::drop::Drop>::drop", 0x392f8e0)
FREE, RESUME = visitor.FREE, visitor.RESUME
PANIC = (9, "core::panicking::panic_in_cleanup", 0x64df4c0)
GOT = {0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}


def sites(marker, pending, triggers):
    prefix = DROP + "state::l1_map::L1Map<u64, state::"
    a = (4, prefix + f"Cell<state::{marker}>>>", pending)
    b = (4, prefix + f"Trigger<state::{marker}>>>", triggers)
    return DROP + f"state::Book<state::{marker}>>", [TREE, FREE, a, b, FREE, a, b, RESUME, PANIC]


SITES = {
    FIRST: sites("First", 0x38ef560, 0x38ef150),
    SECOND: sites("Second", 0x38ef6f0, 0x38ef2b0),
}


def build_delta(records, bodies_sha, census_sha):
    packet = "research/work-items/" + HERE.name + "/"
    src, doc = packet + "bodies.bin", packet + "census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        require(row["end"] > start,
                f"window end {row['end']:#x} not after start {start:#x}")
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
    owner = 0x38cef40 if start == FIRST else 0x38cfd70
    require(image.fdes[owner] == owner + 1134, "caller FDE")
    calls = {}
    for pc in (owner + 0x1a7, owner + 0x45b):
        raw = image.read(pc-5, 10, ".text")
        require(raw == bytes.fromhex("488d7c2470e8") + struct.pack("<i", start-pc-5), "stack argument")
        calls[hex(pc)] = raw.hex()
    return dict(caller=hex(owner), end=hex(image.fdes[owner]), calls=calls)


def check_helper(objects, unit, ref, dest, image, name):
    if ref["st_shndx"] == "SHN_UNDEF":
        unit, ref = objects.globals[ref.name]
    sec = ref["st_shndx"]
    if ref["st_info"]["type"] == "STT_SECTION":
        ref, = [s for s in unit["symbols"] if s["st_shndx"] == sec
                and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    body = objects.data(unit, sec)
    target = image.read(dest, image.fdes[dest]-dest, ".text")
    require(objects.names[ref.name] == name and ref["st_value"] == 0
            and ref["st_size"] == len(body), "helper")
    row = dict(symbol=name, source_length=len(body), target_length=len(target),
               source_sha256=digest(body), target_sha256=digest(target))
    if dest == TREE[2]:
        require(len(body) == len(target) == 730, "set helper extent")
        skip = set()
        for off, rel in unit["relocs"][sec].items():
            require(rel["r_info_type"] in (2, 4, 9) and rel["r_addend"] == -4, "tree relocation")
            skip.update(range(off, off+4))
        diffs = [i for i in range(730) if i not in skip and body[i] != target[i]]
        require(diffs == [67, 68, 69, 70, 72, 73, 74, 428, 429, 430, 431, 433, 434, 435], "tree gap")
        return dict(row, differences=diffs)
    if "Cell<" in name:
        lengths, ring, tree = (506, 388), (0x6f, 224), (0xf5, 216)
    else:
        lengths, ring, tree = (447, 349), (0x6e, 208), (0xe4, 200)
    require((len(body), len(target)) == lengths, "map helper mismatch")
    for (off, stride), opcode in zip((ring, tree), ("4969f7", "48694c24"), strict=True):
        prefix = bytes.fromhex(opcode)
        if off == tree[0]:
            prefix += bytes([24 if stride == 216 else 16])
        require(target[off:off+len(prefix)+4] == prefix + struct.pack("<I", stride), "row width")
    return dict(row, ring_stride=ring[1], tree_stride=tree[1])


def unwind(unit, sym, image, frame):
    section = unit["elf"].get_section_by_name
    rels = {r["r_offset"]: r for r in section(".rela.eh_frame").iter_relocations()}
    at, = [i for i, r in rels.items() if unit["symbols"][r["r_info_sym"]]["st_shndx"] == sym["st_shndx"]]
    data = section(".eh_frame").data()
    n = 4 + struct.unpack_from("<I", data, at-8)[0]
    src = data[at-8:at-8+n]
    dst = image.read(frame["fde"], 52, ".eh_frame")
    extra = 0 if frame["start"] == FIRST else 4
    require(len(src) == n == 52+extra and struct.unpack_from("<I", dst)[0] == 48, "FDE lengths")
    require(src[12:17] == dst[12:17] == struct.pack("<IB", 156, 4), "range and augmentation")
    require(src[21:] == dst[21:] + bytes(extra), "CFI and trailing DW_CFA_nop")
    lsda = section(".gcc_except_table." + sym.name)
    require(not section(".rela" + lsda.name) and lsda.data() ==
            image.read(frame["lsda"], 36, ".gcc_except_table"), "LSDA")
    for pos, target in [(at, sym["st_shndx"]), (at+9, unit["elf"].get_section_index(lsda.name))]:
        rel = rels[pos]
        require(rel["r_info_type"] == 2 and rel["r_addend"] == 0 and
                unit["symbols"][rel["r_info_sym"]]["st_shndx"] == target, "FDE relocation")
    return dict(frame, object_fde=src.hex(), target_fde=dst.hex(),
                extra_object_nops=extra, lsda_bytes=lsda.data().hex())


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
    require(code[0x4e] == 0xe9 and code[0x89] == 0xe8, "tail and unwind call")
    other = SECOND if start == FIRST else FIRST
    crossed = bytearray(code)
    for slot in [2, 3, 5, 6]:
        off = fields[slot]["offset"]
        struct.pack_into("<i", crossed, off, SITES[other][1][slot][2]-start-off-4)
    require(model.same(dict(body=body.hex(), fields=fields), crossed) and not accepts(crossed),
            "other map family must fail the destination check")
    return body, dict(object_symbol=sym.name, start=start, end=end, symbol=symbol, source_offset=offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(code),
                      raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(free),
                      raw_target=code.hex(), context=context(image, start),
                      unwind=unwind(unit, sym, image, frame), relocations=fields, helpers=helpers)


def check_control(directory, image, row):
    objects = model.Objects(directory / "objects")
    (unit, sym), = [(f, s) for f in objects.files for s in f["symbols"]
                    if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                    and objects.names[s.name] == row["symbol"]]
    sec = sym["st_shndx"]
    body = objects.data(unit, sec)
    start = row["start"]
    code = image.read(start, image.fdes[start] - start)
    require(len(body) == sym["st_size"] == 135 and len(code) == 156, "required map")
    print("required map", hex(start), digest(body), len(body), "vs", len(code))


def inspect(directory, image, frames):
    bodies, records = b"", []
    objects = model.Objects(directory / "base" / "objects")
    for start in SITES:
        body, row = compare(objects, image, frames[start], len(bodies))
        bodies += body
        records.append(row)
    a, b = records
    require(a["object_symbol"] != b["object_symbol"] and a["source_offset"] != b["source_offset"],
            "separate instantiations")
    require(a["helpers"]["0x392f8e0"] == b["helpers"]["0x392f8e0"], "shared set helper")
    require(len(set(a["helpers"]) | set(b["helpers"])) == 5, "distinct map helpers")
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
    print("PASS contexts, operands, CFI, LSDA, swapped map targets, every byte flipped, shift and both length controls")


if __name__ == "__main__":
    main()
