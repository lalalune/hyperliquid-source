"""Static comparison of the complete spot display-name symbol and its data."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path.cwd() / "tools"))
from byte_progress import compare
from unwind_compare_115 import Object, SHA256, load_target, require

HERE = Path(__file__).resolve().parent
VA, END = 0x421b2e0, 0x421b42b
SOURCE = "l1/src/spot_meta.rs"
FLAGS = ("rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -O "
         "-Ccodegen-units=1 -Coverflow-checks=yes --crate-type=cdylib --emit=obj "
         "-Csave-temps -Clto=thin -Cllvm-args=-inline-threshold=225 "
         "-Cllvm-args=-inline-cold-callsite-threshold=25").split() + [SOURCE]
# RELA field offset, kind, compiler name fragment, slot or symbol address.
FIELDS = (
    (34, 9, "outcome", 0x64e5a60),
    (98, 9, "7Display3fmt", 0x64df6c8),
    (110, 2, ".Lanon.", 0x430b45),
    (124, 9, "12format_inner", 0x64df6e8),
    (179, 9, "_rjem_malloc", 0x64df480),
    (202, 9, "memcpy", 0x64df508),
    (221, 9, "_rjem_malloc", 0x64df480),
    (279, 2, "rel.ro.", 0x64768d8),
    (285, 9, "13unwrap_failed", 0x64df830),
    (311, 9, "12handle_error", 0x64df498),
    (327, 9, "12handle_error", 0x64df498),
)
SLOTS = {0x64e5050: VA, 0x64e5a60: 0x3c087b0, 0x64df6c8: 0x1689420,
         0x64df6e8: 0x141e3a0, 0x64df480: 0x6355830, 0x64df830: 0x1680c10,
         0x64df498: 0x141e264, 0x64768d8: 0x432b6f}


def digest(data):
    return sha256(data).hexdigest()


def object_data(obj, section):
    refs = obj.relocations(section)
    _, _, fs, fo, size = obj.syms[refs[110][1]]
    fmt = obj.section(fs)[fo:fo+size]
    _, _, ls, lo, _ = obj.syms[refs[279][1]]
    loc = obj.section(ls)[lo:lo+24]
    kind, index, addend = obj.relocations(ls)[lo]
    require(kind == 1 and loc[:8] == bytes(8), "location pointer")
    _, _, ps, po, _ = obj.syms[index]
    length, line, column = struct.unpack_from("<QII", loc, 8)
    path = obj.section(ps)[po+addend:po+addend+length].decode()
    return dict(fmt=fmt.hex(), file=path, length=length, line=line, column=column)


def build(control=False):
    text = (HERE / SOURCE).read_text(encoding="utf-8")
    if control:
        # Preserve all source coordinates while removing the empty-table branch.
        text = text.replace("if len == 0 {", "if false {").replace("let len =", "let _len =")
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / SOURCE).parent.mkdir(parents=True)
        (root / SOURCE).write_text(text, encoding="utf-8")
        subprocess.run(FLAGS, cwd=root, check=True)
        path, = root.glob("spot_meta.spot_meta.*.o")
        obj = Object(path.read_bytes())
        (_, sec, offset, size), = [item for item in obj.functions() if "name" in item[0]]
        require(offset == 0 and size == END-VA, "name extent")
        raw, spans = obj.body(sec, offset, size)
        rel = [dict(offset=p, width=4, kind=k, symbol=obj.symbol(s), addend=a)
               for p, (k, s, a) in sorted(obj.relocations(sec).items())]
        require(spans == tuple((r["offset"], 4) for r in rel), "field spans")
        if control:
            return raw, rel
        return raw, rel, obj.frame(sec, offset), object_data(obj, sec)


def context(image, data):
    require(image.fdes[VA]["end"] == END and image.fdes[0x2348510]["end"] == 0x23489e9,
            "name and caller FDE")
    for pc in (0x2348591, 0x234886c):
        code = image.body(pc, 6)
        require(code[:2] == b"\xff\x15" and
                pc+6+struct.unpack_from("<i", code, 2)[0] == 0x64e5050, "name caller")
    for slot, dest in SLOTS.items():
        require(image.slots[slot] == hex(dest), "linked references")
    require(image.fdes[0x3c087b0]["end"] == 0x3c08902, "lookup extent")
    require(image.body(0x3c08855, 2) == b"\xb0\x02" and
            image.body(0x3c088b7, 8) == bytes.fromhex("c60304b003884308"), "lookup tags")
    sec = image.secs[".rela.dyn"]
    relocations = image.data[sec["offset"]:sec["offset"]+sec["size"]]
    info, = [v for a, v, add in struct.iter_unpack("<QQq", relocations) if a == 0x64df508 and add == 0]
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 6 and symbols[info >> 32][0] == "memcpy", "memcpy GLOB_DAT")
    fmt = image._offset(".rodata", 0x430b45)
    require(image.data[fmt:fmt+4].hex() == data["fmt"] == "012bc000", "format bytes")
    loc = image._offset(".data.rel.ro", 0x64768d8)
    path = image._offset(".rodata", 0x432b6f)
    require(image.data[path:path+19].decode() == data["file"] == SOURCE and
            struct.unpack_from("<QII", image.data, loc+8) ==
            (data["length"], data["line"], data["column"]) == (19, 119, 33), "location")


def check_frame(frame, target):
    for key in ("range", "cie", "personality", "lsda", "sites", "types", "filters"):
        require(frame[key] == target[key], key)
    # The ET_REL ends with four additional DW_CFA_nop bytes.
    require(frame["cfa"] == target["cfa"] + bytes(4), "CFA and four nops")


def place(raw, fields):
    require(len(raw) == END-VA and len(fields) == len(FIELDS), "extent")
    linked = bytearray(raw)
    for r, (pos, kind, tag, address) in zip(fields, FIELDS):
        require((r["offset"], r["kind"], r["width"], r["addend"]) == (pos, kind, 4, -4)
                and tag in r["symbol"], "RELA")
        opcode = {98: b"\x48\x8b\x05", 110: b"\x48\x8d\x35",
                  279: b"\x48\x8d\x3d"}.get(pos, b"\xff\x15")
        require(raw[pos-len(opcode):pos+4] == opcode+bytes(4), "field template")
        struct.pack_into("<i", linked, pos, address - 4 - (VA+pos))
    return bytes(linked)


def inspect(image, raw, fields, frame, data):
    context(image, data)
    check_frame(frame, image.frame(VA))
    target = image.body(VA, END-VA)
    stats = compare(raw, target, fields)
    require(stats["raw_equal_bytes"] == stats["equal_non_relocation_bytes"] ==
            stats["non_relocation_bytes"] == 287, "fixed bytes")
    linked = place(raw, fields)
    require(linked == target, "placement")
    return linked


def main():
    image = load_target()
    result = build()
    require(result == build(), "two clean builds")
    linked = inspect(image, *result)
    raw, fields, frame, data = result
    wrong, rel = build(control=True)
    diff = list(compare(wrong, linked, rel)["non_relocation_difference_offsets"])
    require(diff[:2] == [61, 144] and rel[7]["offset"] == 291 and
            wrong[276:279] == b"\x48\xc7\xc0", "cold order control")
    doc = dict(target_sha256=SHA256, start=VA, end=END, command=FLAGS, symbol="name",
               source_sha256=digest((HERE / SOURCE).read_bytes()), raw=raw.hex(),
               raw_sha256=digest(raw), placed_sha256=digest(linked),
               fields=fields, bindings=FIELDS, slots=SLOTS, data=data,
               frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()},
               control=dict(raw=wrong.hex(), fields=rel, fixed_diff=diff))
    print("node #115", SHA256, hex(VA), hex(END))
    print("name raw 287/331 fixed 287/287 placed 331/331", digest(linked))
    print("caller 0x2348510 via 0x64e5050 at 0x2348591 and 0x234886c")
    print("CIE equal, object CFA has four trailing DW_CFA_nop, no LSDA")
    print("data", data)
    for pos, kind, tag, address in FIELDS:
        print(pos, kind, tag, hex(address), linked[pos:pos+4].hex())
    print("without the empty-table check, fixed differences", diff)
    for name, blob in (("placed.bin", linked), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if "--write" in sys.argv:
            (HERE / name).write_bytes(blob)
        require((HERE / name).read_bytes() == blob, name)


if __name__ == "__main__":
    main()
