"""Compare the rolling appender destructor. Run from the repository root."""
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
FLAGS = ("rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu "
         "--crate-type=cdylib --emit=obj -Copt-level=3 -Coverflow-checks=yes "
         "-Ccodegen-units=1 -Clto=thin -Cllvm-args=-inline-threshold=225 "
         "-Cllvm-args=-inline-cold-callsite-threshold=100 -Csave-temps appender.rs").split()
VA, TABLE, RESUME = 0x15acde0, 0x63ffc70, 0x63f0a50
SITES = [(29, 29, 259, 0), (124, 5, 379, 0), (189, 5, 326, 0),
         (319, 5, 447, 1), (324, 110, 0, 0), (434, 5, 447, 1), (439, 14, 0, 0)]
LOCAL = {"9flush_buf17h": 0x1533e80, "std..io..error..Error$GT$17h": 0x1538380,
         "3ptr68drop_in_place$LT$alloc..boxed..Box": 0x15a8dc0}
GOT = {"_rjem_sdallocx": (0x64df4a0, 0x635de30), "close": (0x64dfe78, "close"),
       "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup": (0x64df4c0, 0x1680cab)}


def digest(data):
    return sha256(data).hexdigest()


def build(flags):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "appender.rs").write_bytes((HERE / "appender.rs").read_bytes())
        subprocess.run(flags, cwd=root, check=True)
        path, = sorted(root.glob("appender.appender.*.rcgu.o"))
        obj = Object(path.read_bytes())
        names = {n: (i, off, size) for syms, i, off, size in obj.functions() for n in syms}
        name, = [n for n in names if "drop_in_place$LT$appender..Appender$GT$" in n]
        i, off, size = names[name]
        raw, fields = obj.body(i, off, size)
        require(off == 0, "function offset")
        rel = []
        for p, (k, s, a) in sorted(obj.relocations(i).items()):
            symbol = obj.symbol(s)
            if k == 4 and symbol != "_Unwind_Resume":
                require(symbol in names, "local definition")
            rel.append(dict(offset=p, kind=k, symbol=symbol, addend=a, width=4))
        require(fields == tuple((r["offset"], 4) for r in rel), "object fields")
        return raw, rel, obj.frame(i, off), name


def check_dynamic(image, section, slot, kind, symbol):
    sec = image.secs[section]
    data = image.data[sec["offset"]:sec["offset"]+sec["size"]]
    info, = [v for at, v, _ in struct.iter_unpack("<QQq", data) if at == slot]
    names = list(image._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == kind and names[info >> 32][0] == symbol, symbol)


def context(image):
    at = image._offset(".data.rel.ro", TABLE)
    require(struct.unpack_from("<QQ", image.data, at+8) == (112, 8), "layout")
    methods = {0: VA, 24: 0x474d260, 32: 0x474d4c0, 40: 0x15b4cf0}
    for off, dest in methods.items():
        require(image.slots[TABLE+off] == hex(dest) and dest in image.fdes, "appender method")
    require(image.fdes[0x15a3b90]["end"] == 0x15a6509, "builder")
    call = image.body(0x15a622c, 13)
    require(call[:9] == bytes.fromhex("488dbc24c0000000e8") and
            0x15a6239 + struct.unpack_from("<i", call, 9)[0] == VA, "builder stack cleanup")
    pos = image._offset(".plt", RESUME)
    require(image.data[pos:pos+2] == b"\xff\x25", "resume stub")
    slot = RESUME + 6 + struct.unpack_from("<i", image.data, pos+2)[0]
    check_dynamic(image, ".rela.plt", slot, 7, "_Unwind_Resume")
    check_dynamic(image, ".rela.dyn", GOT["close"][0], 6, "close")
    for site, size in ((0x1533e80, 346), (0x1538380, 209), (0x15a8dc0, 130)):
        require(image.fdes[site]["end"] == site+size, "helper extent")


def check_frame(frame, target):
    require(frame["sites"] == SITES, "landing pads")
    for key in ("range", "cie", "cfa", "personality", "lsda", "sites", "types", "filters"):
        require(frame[key] == target[key], key)


def place(image, raw, fields):
    require(len(raw) == 453 == image.fdes[VA]["end"] - VA, "extent")
    require(len(fields) == 17, "field count")
    linked = bytearray(raw)
    bindings = []
    for r in fields:
        pos, symbol = r["offset"], r["symbol"]
        if symbol in GOT:
            address, dest = GOT[symbol]
            if symbol != "close":
                require(image.slots[address] == hex(dest), "GOT destination")
            kind, op = 9, b"\xff\x25" if pos == 243 else b"\xff\x15"
        else:
            if symbol == "_Unwind_Resume":
                dest = RESUME
            else:
                matches = [v for key, v in LOCAL.items() if key in symbol]
                require(len(matches) == 1, "local helper")
                dest = matches[0]
            address, kind, op = dest, 4, b"\xe8"
        require((r["kind"], r["addend"], r["width"]) == (kind, -4, 4), "relocation kind")
        require(linked[pos-len(op):pos+4] == op + bytes(4), "operand")
        struct.pack_into("<i", linked, pos, address - 4 - (VA + pos))
        bindings.append({**r, "address": address, "destination": dest})
    require(linked == image.body(VA, 453), "placed body")
    return bytes(linked), bindings


def main():
    image = load_target()
    context(image)
    raw, fields, frame, symbol = build(FLAGS)
    require((raw, fields, frame, symbol) == build(FLAGS), "clean rebuild")
    check_frame(frame, image.frame(VA))
    stats = compare(raw, image.body(VA, 453), fields)
    require(stats["raw_equal_bytes"] == stats["equal_non_relocation_bytes"] == 385,
            "comparison counts")
    placed, bindings = place(image, raw, fields)
    control = [f.replace("callsite-threshold=100", "callsite-threshold=25") for f in FLAGS]
    require(len(build(control)[0]) == 389, "cold inlining control")
    print("node #115", SHA256, hex(VA), symbol)
    print("raw 385/453 fixed 385/385 placed 453/453", digest(placed))
    print("table", hex(TABLE), "size 112 align 8, stack call 0x15a6234")
    print("CIE CFA LSDA agree", frame["sites"])
    for b in bindings:
        print(b["offset"], b["symbol"], hex(b["address"]), b["destination"])
    print("Rejected cold callsite threshold 25, 389 bytes")
    doc = dict(target_sha256=SHA256, compiler=FLAGS, start=VA, end=VA+453, symbol=symbol,
               source_sha256=digest((HERE / "appender.rs").read_bytes()), raw=raw.hex(),
               raw_sha256=digest(raw), placed_sha256=digest(placed), fields=bindings,
               frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()})
    for name, data in (("placed.bin", placed), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)


if __name__ == "__main__":
    main()
