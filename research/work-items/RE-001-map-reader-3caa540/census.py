"""Compare the complete #115 41-byte pair reader with two offline object builds."""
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
START = 0x3CAA540
WINDOW_PREFIX = "node115-fp-map41-reader-"


def build_delta(records, bodies_sha, census_sha):
    # Wave 4 already owns the extent. Keep the independent comparison only.
    return dict(windows=[], evidence_sha256={})


def unwind(f, symbol, image, frame):
    elf = f["elf"]
    section = elf.get_section_by_name
    offset, = [r["r_offset"] for r in section(".rela.eh_frame").iter_relocations()
               if f["symbols"][r["r_info_sym"]]["st_shndx"] == symbol["st_shndx"]]
    data = section(".eh_frame").data()
    size = struct.unpack_from("<I", data, offset-8)[0] + 4
    source = data[offset-8:offset-8+size]
    target = image.read(frame["fde"], size, ".eh_frame")
    # Skip CIE delta, PC-relative start and LSDA pointer. Compare the full CFI.
    require(source[16] == 4 and source[:4]+source[12:17]+source[21:] ==
            target[:4]+target[12:17]+target[21:], "FDE range or CFI")
    lsda = section(".gcc_except_table.m_41").data()
    require(not section(".rela.gcc_except_table.m_41") and
            image.read(frame["lsda"], len(lsda), ".gcc_except_table") == lsda, "LSDA")
    return dict(frame, cfi=source[21:].hex(), lsda_bytes=lsda.hex())


def locations(objects, f, symbol, field, image, va):
    reloc = f["relocs"][symbol["st_shndx"]][field["offset"]]
    n = f["symbols"][reloc["r_info_sym"]]["st_shndx"]
    _, length, line, column = struct.unpack("<QQII", objects.data(f, n))
    ref = f["relocs"][n][0]
    text = f["symbols"][ref["r_info_sym"]]
    off = text["st_value"] + ref["r_addend"]
    src = objects.data(f, text["st_shndx"])[off:off+length]
    _, size, ln, col = struct.unpack("<QQII", image.read(va, 24, ".data.rel.ro"))
    dst = image.read(image.relative[va], size)
    name = src.split(b"/")[-1]
    require(dst.endswith(b"/serde_json/src/" + name) and col == column, "panic location")
    return dict(file=name.decode(), column=col, target_line=ln, build_line=line)


def inspect(directory, image, frame):
    objects = model.Objects(directory)
    functions = list(objects.functions())
    code = image.read(START, frame["end"]-START, ".text")

    def root(name):
        (f, s), = [(file, sym) for file in objects.files for sym in file["symbols"]
                   if sym.name == name and sym["st_size"]]
        body = objects.data(f, s["st_shndx"])
        require(s["st_info"]["type"] == "STT_FUNC" and s["st_value"] == 0 and
                len(body) == s["st_size"] == len(code), "complete extent")
        m, = [m for m in functions if m["role"] == model.ROOT and m["body"] == body.hex()]
        return f, s, body, m

    f, s, body, reader = root("m_41")
    _, _, control, other = root("m_40")
    require(not model.same(other, code), "40-byte pair accepted")
    edges = model.match(reader, code, START, image)
    require(edges, "reader, switch, GOT or vtable mismatch")
    fmt, = [va for role, va in edges if role == "MapVisitor::fmt"]
    text = image.read(fmt, image.fdes[fmt]-fmt, ".text")
    require(any(m["role"] == "MapVisitor::fmt" and model.match(m, text, fmt, image) is not None
                for m in functions), "expecting literal")
    def accepts(candidate):
        if model.match(reader, candidate, START, image) != edges:
            return False
        # The shared matcher checks only RELRO membership for panic sites.
        for field in reader["fields"]:
            if "location" in field:
                off = field["offset"]
                va = START + off + 4 + struct.unpack_from("<i", candidate, off)[0]
                if va not in image.relative:
                    return False
        return True

    require(accepts(code), "binding")
    fields = reader["fields"]
    free = set(range(len(code)))
    for field in fields:
        off = field["offset"]
        require(field["addend"] == -4 and set(range(off, off+4)) <= free, "mask")
        free.difference_update(range(off, off+4))
        va = START + off + 4 + struct.unpack_from("<i", code, off)[0]
        field["destination"] = hex(va)
        if field["kind"] == model.GOTPCREL:
            field["via_got"] = hex(image.relative[va])
        if "location" in field:
            field["location"] = locations(objects, f, s, field, image, va)
        if "vtable" in field:
            require(va not in image.moved and image.read(va, 8) == bytes(8), "visitor drop")
            field["formatter"] = hex(fmt)
        shifted = bytearray(code)
        shifted[off] ^= 1
        require(not accepts(shifted), "shifted relocation accepted")
    require(not model.same(reader, code[:-1]) and not model.same(reader, code+b"\xcc"), "extent control")
    for off in free:
        bad = bytearray(code)
        bad[off] ^= 1
        require(not model.same(reader, bad), "unmasked mutation accepted")
    calls = [0x40C8A21, 0x40C8B28]
    for pc in calls:
        require(image.read(pc, 5, ".text") == b"\xe8" + struct.pack("<i", START-pc-5), "caller")
    row = dict(start=START, end=frame["end"], source_offset=0, source_body_sha256=digest(body),
               target_body_sha256=digest(code), raw_equal=sum(x == y for x, y in zip(code, body)),
               outside=len(free), control_sha256=digest(control), callers=list(map(hex, calls)),
               unwind=unwind(f, s, image, frame), relocations=fields)
    return body, row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(len({d.resolve() for d in args.builds}) == 2, "distinct build directories")
    image = model.Image()
    frame, = [f for f in model.visitors.eh_frame_records(image.data)[1] if f["start"] == START]
    body, row = inspect(args.builds[0]/"objects", image, frame)
    require(inspect(args.builds[1]/"objects", image, frame) == (body, row), "build drift")
    doc = dict(target_sha256=model.SHA, records=[row])
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "retained " + name)
    print(model.SHA, hex(START), hex(frame["end"]), "two builds", digest(body), flush=True)
    print(len(body), "bytes,", row["raw_equal"], "raw equal,", row["outside"], "outside fields equal", flush=True)
    print("PASS CFI, LSDA, switch, visitor fmt, xrefs, extent, 40-byte pair, all unmasked byte flips and",
          len(row["relocations"]), "shifted fields", flush=True)


if __name__ == "__main__":
    main()
