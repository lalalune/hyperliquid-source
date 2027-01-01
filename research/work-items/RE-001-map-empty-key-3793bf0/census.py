"""RE-001 #3906. Empty-key L1Map copied-byte visitor and tuple error path."""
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
model = prior.model
require, digest = model.require, model.digest
START = 0x3793bf0
TUPLE = 0x380aa90
FMT = 0x38db600
WINDOW_PREFIX = "node115-fp-map-empty-key-"


def resolve(objects, unit, ref):
    if ref["st_shndx"] == "SHN_UNDEF":
        return objects.globals[ref.name]
    return unit, ref


def vtable(obj, unit, ref, image, frames):
    unit, ref = resolve(obj, unit, ref)
    sec, pos = ref["st_shndx"], ref["st_value"]
    header = obj.data(unit, sec)[pos:pos+24]
    require(header == image.read(0x646ad10, 24) == struct.pack("<QQQ", 0, 0, 1), "tuple layout")
    require(not any(pos+i in unit["relocs"][sec] or 0x646ad10+i in image.relative
                    for i in range(24)), "header relocations")
    rel = unit["relocs"][sec][pos+24]
    require(rel["r_info_type"] == 1 and rel["r_addend"] == 0 and
            image.relative[0x646ad28] == FMT, "formatter slot")
    f, sym = resolve(obj, unit, unit["symbols"][rel["r_info_sym"]])
    require("TupleVisitor<p06rows::Empty, ()>" in obj.names[sym.name], "expectation type")
    return compare(obj, f, sym, image, frames, FMT, [(14, 2, "literal", 0x7a0390)])[1]


def compare(obj, f, sym, image, frames, start, expected):
    frame = frames[start]
    code = image.read(start, frame["end"]-start, ".text")
    sec = sym["st_shndx"]
    body = obj.data(f, sec)
    require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
            len(body) == sym["st_size"] == len(code), "extent")
    fields = []
    for (off, rel), (at, kind, role, dest) in zip(sorted(f["relocs"][sec].items()), expected, strict=True):
        require(at == off and kind == rel["r_info_type"] and rel["r_addend"] == -4, "operand")
        ref = f["symbols"][rel["r_info_sym"]]
        field = dict(offset=off, kind=kind, role=role, addend=-4, destination=hex(dest))
        if role == "Location":
            field["location"] = prior.location(obj, f, ref, dest, image)
        elif role == "tuple vtable":
            field["formatter"] = vtable(obj, f, ref, image, frames)
        elif role == "literal":
            data = bytes.fromhex(obj.constant(f, ref, -4, sec)["bytes"])
            require(data == image.read(dest, len(data), ".rodata"), "format literal")
            if start == FMT:
                require(data == b"a tuple of size 2", "tuple expectation")
            field["literal_hex"] = data.hex()
        else:
            require(obj.role(f, ref) == role, "role")
            if kind == 9:
                got = {0x64df520: 0x1681da0, 0x64dfed0: 0x5c4f380}
                require(image.relative[dest] == got[dest], "GOT")
                field["via_got"] = hex(got[dest])
            if dest == TUPLE:
                g, fn = resolve(obj, f, ref)
                require("TupleVisitor<p06rows::Empty, ()>" in obj.names[fn.name], "tuple")
                field["helper"] = compare(obj, g, fn, image, frames, TUPLE, [
                    (35, 2, "tuple vtable", 0x646ad10), (57, 9, "Unexpected::fmt", 0x64dfed0),
                    (79, 2, "Deserializer::fmt", 0x452a050), (91, 2, "literal", 0x44f07a),
                    (101, 4, "Error::custom", 0x3046740)])[1]
        fields.append(field)

    def accepts(data):
        return model.same(dict(body=body.hex(), fields=fields), data) and all(
            start + off + 4 + struct.unpack_from("<i", data, off)[0] == dest
            for off, _, _, dest in expected)

    require(accepts(code) and not accepts(code[:-1]) and not accepts(code+b"\0"), "comparison")
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        require(not accepts(bad), "mutation")
    row = dict(start=start, end=frame["end"], relocations=fields, source_offset=0,
               symbol=obj.names[sym.name], source_body_sha256=digest(body), target_body_sha256=digest(code),
               raw_equal=sum(x == y for x, y in zip(body, code)), outside=len(body)-4*len(fields))
    if start != FMT:
        section = f["elf"].get_section_by_name
        pc, = [r["r_offset"] for r in section(".rela.eh_frame").iter_relocations()
               if f["symbols"][r["r_info_sym"]]["st_shndx"] == sec]
        data = section(".eh_frame").data()
        size = struct.unpack_from("<I", data, pc-8)[0] + 4
        src = data[pc-8:pc-8+size]
        dst = image.read(frame["fde"], size, ".eh_frame")
        require(frame["lsda"] is None and src[16] == 0 and
                src[:4]+src[12:] == dst[:4]+dst[12:], "CFI")
        row["unwind"] = dict(source=src.hex(), target=dst.hex(), lsda=None)
    return body, row


def inspect(directory, image, frames):
    obj = model.Objects(directory / "objects")
    functions = [(f, s, obj.names[s.name]) for f in obj.files for s in f["symbols"]
                 if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]
                 and "Rows<p06rows::Empty, ()>" in obj.names[s.name]]
    (f, s), = [(f, s) for f, s, name in functions if "Copied" in name and "::visit_seq::<" in name]
    body, row = compare(obj, f, s, image, frames, START, [
        (73, 4, "::visit_u8", TUPLE), (119, 2, "Location", 0x6473f88),
        (125, 9, "panic_const_add_overflow", 0x64df520)])
    caller = 0x3304870
    pc = 0x3304e13
    require(caller <= pc <= image.fdes[caller]-5 and
            image.read(pc, 5) == b"\xe8"+struct.pack("<i", START-pc-5), "caller")
    length, = [s["st_size"] for _, s, n in functions if "::any_inner::<" in n]
    require(length == 1960 and image.fdes[caller]-caller == 2179, "caller control")
    row["caller"] = dict(start=caller, site=pc, source_length=length, target_length=2179)
    # Inspect the map visitor expectation and the enum-key failure in the caller.
    for entry, site, dest in [(caller, 0x3304f2f, 0x35efa20), (caller, 0x330499f, 0x2f3a020),
                              (0x2f3a020, 0x2f3a0ee, 0x33b14b0)]:
        require(entry <= site <= image.fdes[entry]-5 and
                image.read(site, 5) == b"\xe8"+struct.pack("<i", dest-site-5), "context edge")
    for pc, dest in [(0x35efa3b, 0x6467500), (0x36cce9b, 0x79dccb), (0x33b19a7, 0x43fdff)]:
        data = image.read(pc, 7)
        require(data[0:2] == b"\x48\x8d" and data[2] & 0xc7 == 5 and
                pc + 7 + struct.unpack_from("<i", data, 3)[0] == dest, "context address")
    require(image.relative[0x6467518] == 0x36cce90 and
            image.read(0x79dccb, 29) == b"a map or a sequence of tuples" and
            b"there are no variants" in image.read(0x43fdff, 44), "context strings")
    return body, [row]


def build_delta(records, bodies_sha, census_sha):
    prefix = "research/work-items/" + HERE.name + "/"
    src, doc = prefix + "bodies.bin", prefix + "census.json"
    windows = []
    for i, r in enumerate(records):
        start = r["start"]
        lo, hi = r["source_offset"], r["source_offset"] + r["end"] - start
        if lo < 0 or any(lo < w["source"]["offset"] + w["source"]["length"] and w["source"]["offset"] < hi for w in windows):
            raise ValueError("overlapping source range")
        windows.append(dict(
            id=WINDOW_PREFIX + f"{start:x}", target="node115", component="foundation",
            label="L1Map copied-byte sequence visitor, uninhabited key (0x3793bf0)",
            start=start, end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                        length=r["end"]-start, body_sha256=r["source_body_sha256"]),
            source_kind="Independent Rust P06 L1Map visitor with empty enum key and unit value",
            boundary_basis="Complete #115 FDE and rustc 1.95.0 ThinLTO STT_FUNC, CFI checked, no LSDA",
            evidence=doc, relocations=dict(path=doc, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, doc: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct builds")
    image = model.Image()
    frames = {f["start"]: f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] in (START, TUPLE, FMT)}
    body, rows = inspect(args.builds[0], image, frames)
    require(inspect(args.builds[1], image, frames) == (body, rows), "build drift")
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds per layout", digest(body))
    r = rows[0]
    helper = r["relocations"][0]["helper"]
    for part in [r, helper, helper["relocations"][0]["formatter"]]:
        print(hex(part["start"]), hex(part["end"]), "raw", part["raw_equal"], "/", part["end"]-part["start"],
              "equal outside fields", part["outside"])
    print("PASS extent, all one-byte flips, caller edge, visitor and tuple CFI, vtable, literals, GOT")
    print("Caller extent mismatch 1960 / 2179")


if __name__ == "__main__":
    main()
