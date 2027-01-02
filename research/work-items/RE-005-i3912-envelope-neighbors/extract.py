"""#3912. Recover complete unlinked compiler functions without reading any node bytes."""
import hashlib
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.with_name("RE-005-node115-domain-separator")))
from compare import Object, require

ERROR = HERE.with_name("RE-005-node115-error-drop-glue") / "candidate/src/tags.rs"
CARGO = [
    HERE.with_name("RE-002-node115-thinlto-std-vendor-census") / "sv1",
    HERE.with_name("RE-007-i3916-risk-tier-content"),
]
METHODS = {"prefix": ("8identify17h", 540)}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def compose(unit):
    """The largest arm is a size/alignment witness, never constructed."""
    require(unit in METHODS, "unknown Rust method")
    tags = ERROR.read_text()
    require(tags.count("E0([u64; 11])") == 1, "published layout source")
    tags = tags.replace("E0([u64; 11])", "E0([u128; 6])")
    return "#![allow(dead_code)]\nmod status{" + tags + "}\n" + (HERE / (unit + ".rs")).read_text()


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def fields(obj, name):
    """Validate owner, symbols and stride of every SHT_RELA before decoding."""
    idx = obj.names[".rela" + name]
    shoff, = struct.unpack_from("<Q", obj.blob, 40)
    base = shoff + 64 * idx
    link, info = struct.unpack_from("<II", obj.blob, base + 40)
    size, = struct.unpack_from("<Q", obj.blob, base + 56)
    require(obj.secs[idx]["type"] == 4 and link == obj.names[".symtab"]
            and info == obj.names[name] and size == 24, "SHT_RELA owner")
    return sorted(obj.relocs(name), key=lambda ref: ref["offset"])


def frame(obj, name):
    data = obj.bytes(".eh_frame")
    refs = fields(obj, ".eh_frame")
    text, = [r for r in refs if r["section"] == name]
    start = text["offset"] - 8
    cie = start + 4 - u32(data, start + 4)
    fde = data[start:start + 4 + u32(data, start)]
    common = data[cie:cie + 4 + u32(data, cie)]
    selected = [r for r in refs if (cie <= r["offset"] < cie + len(common)
                or start <= r["offset"] < start + len(fde))]
    require(selected == [text] and text["kind"] == 2 and
            text["addend"] == text["value"] == u32(fde, 8) == 0,
            "sole PC32 FDE text reference")
    require(common[8:12] == b"\x01zR\0" and not fde[16] and
            ".gcc_except_table." + name[6:] not in obj.names and
            u32(fde, 12) == len(obj.bytes(name)), "no personality or LSDA")
    return dict(cie_offset=cie, fde_offset=start, cie=common.hex(), fde=fde.hex(),
                references=selected)


def extract(unit, paths):
    frag, length = METHODS[unit]
    (obj, name), = [hit for path in paths for hit in Object(path).candidates(frag, length, 0)]
    require(obj.blob[:6] == b"\x7fELF\x02\x01" and
            struct.unpack_from("<HH", obj.blob, 16) == (1, 62), "Linux x86-64 ET_REL")
    sec = obj.secs[obj.names[name]]
    data = obj.bytes(name)
    require(sec["flags"] == 6 and sec["size"] == len(data) == length, "whole STT_FUNC")
    refs = fields(obj, name)
    for r in refs:
        i = r["offset"]
        op = {4: b"\xe8", 9: b"\xff\x15"}.get(r["kind"])
        require(op and data[i-len(op):i] == op and data[i:i+4] == bytes(4) and
                r["value"] == 0 and r["addend"] == -4, "unplaced call")
        r["width"] = 4
    return obj.blob, dict(unit=unit, section=name, elf_sha256=sha(obj.blob), elf_bytes=len(obj.blob),
                          source_offset=sec["offset"], source_body_sha256=sha(data),
                          source_input_sha256=sha(compose(unit).encode()), relocations=refs,
                          rela_offset=obj.secs[obj.names[".rela"+name]]["offset"],
                          unwind=frame(obj, name))


def reparse(unit, raw):
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "probe.o"
        path.write_bytes(raw)
        return extract(unit, [path])[1]


def path_for(unit):
    require(unit in METHODS, "unknown method")
    return HERE / (unit + ".elf.hex")


def main():
    op, unit, folder = sys.argv[1:]
    root = Path(folder)
    if op == "compose":
        (root / "main.rs").write_text(compose(unit))
    elif op == "select":
        raw, record = extract(unit, sorted(root.glob("probe.probe.*.rcgu.o")))
        (root / "selected.o").write_bytes(raw)
        print(unit, record["elf_sha256"], record["source_body_sha256"], record["section"])
    else:
        raw = (root / "selected.o").read_bytes()
        reparse(unit, raw)
        path = path_for(unit)
        if op == "export":
            path.write_text(raw.hex() + "\n")
        else:
            require(op == "check" and raw == bytes.fromhex(path.read_text()), "ET_REL replay")


if __name__ == "__main__":
    main()
