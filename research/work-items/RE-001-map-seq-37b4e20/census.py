"""RE-001 #3906. Compare complete node #115 JSON sequence visitors."""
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
WINDOW_PREFIX = "node115-fp-map-seq-tag-"
# Pair stride, caller, next element, growth slot, growth destination, builder.
SITES = {
    0x37A1460: (40, 0x3C9BA81, 0x3F61720, 0x64E67A0, 0x43BBC60, 0x3CBD520),
    0x37A2430: (56, 0x3C829C1, 0x3F54310, 0x64E65A0, 0x43BD400, 0x3CB8B40),
    0x37B4E20: (41, 0x3CAA631, 0x3F691B0, 0x64E64E8, 0x43BC7C0, 0x3CC50F0),
}


def build_delta(records, bodies_sha, census_sha):
    if records:
        raise ValueError('records would be discarded: %r' % (len(records),))
    # All three addresses already have registrations in other packets.
    return dict(windows=[], evidence_sha256={})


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


def compare(objects, visitors, image, frame, source_offset):
    start = frame["start"]
    stride, pc, element, slot, growth, build = SITES[start]
    code = image.read(start, frame["end"]-start, ".text")
    require(image.read(pc, 5, ".text") == b"\xe8" + struct.pack("<i", start-pc-5), "caller")
    reader, = [m for m in visitors if model.same(m, code)]
    body = bytes.fromhex(reader["body"])
    f, sym = next((f, s) for f in objects.files for s in f["symbols"]
                  if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] == len(code)
                  and s["st_value"] == 0 and objects.data(f, s["st_shndx"]) == body)
    name = objects.names[sym.name]
    require("MapVisitor" in name and "visit_seq" in name, "visitor symbol")
    fields = reader["fields"]
    expected = [
        ("SeqAccess::next_element_seed", element), ("RawVec::grow_one", growth),
        ("sdallocx", 0x635DE30), ("build", build), ("Error::custom", 0x46F3240),
        ("sdallocx", 0x635DE30), ("_Unwind_Resume", 0x63F0A50)]
    destinations = [element, slot, 0x64DF4A0, build, 0x79DCE8, 0x46F3240, 0x64DF4A0, 0x63F0A50]

    def resolve(candidate):
        return [start + field["offset"] + 4 + struct.unpack_from("<i", candidate, field["offset"])[0]
                for field in fields]

    def accepts(candidate):
        return model.match(reader, candidate, start, image) == expected and resolve(candidate) == destinations

    require([r["kind"] for r in fields] == [4, 9, 9, 4, 2, 4, 9, 4], "relocations")
    require(bytes.fromhex(fields[4]["bytes"]) == b"duplicate key" and accepts(code), "call or literal")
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
    controls = []
    for other in visitors:
        if other is reader or len(other["body"]) != 2*len(code):
            continue
        data = bytes.fromhex(other["body"])
        differences = [[i, code[i], data[i]] for i in sorted(free) if code[i] != data[i]]
        require(not model.same(other, code) and differences, "control accepted")
        controls.append(dict(sha256=digest(data), differences=differences))
    require([c["differences"] for c in controls] ==
            {41: [[[0x10a, 3, 2]]], 56: [[[0x2c, 4, 8]]]}.get(stride, []), "layout control")
    return body, dict(start=start, end=frame["end"], stride=stride, caller=hex(pc), symbol=name,
                      source_offset=source_offset, source_body_sha256=digest(body),
                      target_body_sha256=digest(code), raw_equal=sum(x == y for x, y in zip(code, body)),
                      outside=len(free), controls=controls, unwind=unwind(f, sym, image, frame),
                      relocations=fields)


def inspect(directory, image, frames):
    objects = model.Objects(directory / "objects")
    visitors = [m for m in objects.functions() if m["role"] == "MapVisitor::visit_seq"]
    bodies, records = b"", []
    for start in SITES:
        body, row = compare(objects, visitors, image, frames[start], len(bodies))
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
    doc = dict(target_sha256=model.SHA, records=rows)
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, "two builds", digest(body))
    for r in rows:
        print(hex(r["start"]), hex(r["end"]), "raw", r["raw_equal"], "/", r["end"]-r["start"],
              "outside fields equal", r["outside"], "LSDA bytes", len(r["unwind"]["lsda_bytes"])//2)
    print("PASS callers, destinations, literal, CFI, LSDA, extent, all unmasked flips, 24 shifted fields")
    print("PASS same-length controls rejected at +0x10a (tag 2) and +0x2c (alignment 8)")


if __name__ == "__main__":
    main()
