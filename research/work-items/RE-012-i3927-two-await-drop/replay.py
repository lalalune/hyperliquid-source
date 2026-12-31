"""Offline replay of a nested operation drop from Rust source."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path.cwd() / "tools"))
from unwind_compare_115 import Object, SHA256, load_target, require

HERE = Path(__file__).resolve().parent
TYPES = HERE.parent / "RE-012-node115-node-runtime-p01-probes/harness/src/lib.rs"
START = 0x2ac07c0
CALLER = 0x2aa1c40
RESUME = 0x63f0a50
FLAGS = ("rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition 2021 "
         "-O --crate-type=lib --emit=obj -Coverflow-checks=on").split()
FIELDS = {
    49: ("Leaf", 333, 19, 0x2a9e630),
    84: ("Unw", 330, 133, 0x2a9d0a0),
    122: ("Leaf", 333, 19, 0x2a9e630),
    151: ("Unw", 330, 133, 0x2a9d0a0),
    168: ("Leaf", 334, 50, 0x2a9de10),
    192: ("Leaf", 331, 145, 0x2aa3f90),
    218: ("resume", 0, 0, RESUME),
    235: ("resume", 0, 0, RESUME),
}


def digest(b):
    return sha256(b).hexdigest()


def build(split=False):
    types = TYPES.read_bytes()
    require(digest(types) == "e6a9805b575b08410d941d3f6996172b34eb6a4ba73ba608fdd2b5d943ce79bb", "p01 source")
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "types.rs").write_bytes(b"".join(types.splitlines(keepends=True)[19:39]))
        (d / "stage.rs").write_bytes((HERE / "stage.rs").read_bytes())
        subprocess.run(FLAGS + (["--cfg", "split"] if split else []) + ["stage.rs"], cwd=d, check=True)
        obj = Object((d / "stage.o").read_bytes())
    (names, sec, offset, size), = [r for r in obj.functions() if any("stage..operation.." in n for n in r[0])]
    require(offset == 0 and size == 239, "full symbol")
    raw, fields = obj.body(sec, offset, size)
    rel = [(pos, kind, obj.symbol(sym), add)
           for pos, (kind, sym, add) in sorted(obj.relocations(sec).items())]
    require(tuple((p, 4) for p, *_ in rel) == fields, "relocation widths")
    return names, raw, rel, obj.frame(sec, offset)


def context(image):
    body = image.body(CALLER, 316)
    require(body[7:14] == bytes.fromhex("0fb6874c010000"), "parent tag")
    require(body[23:40] == bytes.fromhex("83f8040f85a4000000488dbb60010000e8"), "state 4")
    require(CALLER + 44 + struct.unpack_from("<i", body, 40)[0] == START, "parent call")
    require((39, 5, 275, 0) in image.frame(CALLER)["sites"], "caller unwind")
    pos = image._offset(".plt", RESUME)
    require(image.data[pos:pos+2] == b"\xff\x25", "resume stub")
    slot = RESUME + 6 + struct.unpack_from("<i", image.data, pos + 2)[0]
    sec = image.secs[".rela.plt"]
    data = image.data[sec["offset"]:sec["offset"] + sec["size"]]
    info, = [v for at, v, add in struct.iter_unpack("<QQq", data) if at == slot and add == 0]
    names = list(image._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 7 and names[info >> 32][0] == "_Unwind_Resume", "resume PLT")
    return slot


def check_frame(frame, target):
    for k in ("range", "cie", "personality", "cfa", "lsda", "sites", "types", "filters"):
        require(frame[k] == target[k], k)
    require(frame["sites"][1:3] == [(167, 5, 222, 0), (191, 5, 205, 0)], "landing pads")


def place(raw, rel, target):
    require(len(raw) == len(target) == 239, "extent")
    require([r[0] for r in rel] == list(FIELDS), "field positions")
    placed = bytearray(raw)
    destinations = {}
    for pos, kind, symbol, add in rel:
        label, ident, size, va = FIELDS[pos]
        require(kind == 4 and add == -4, "PLT32")
        if va == RESUME:
            require(symbol == "_Unwind_Resume", "unwind symbol")
        else:
            marker = "stage..%s$LT$%d_usize$C$%d_usize$GT$" % (label, ident, size)
            require("drop_in_place" in symbol and marker in symbol, "leaf type")
        require(destinations.setdefault(symbol, va) == va, "one destination")
        require(raw[pos-1] == (0xe9 if pos < 168 else 0xe8) and raw[pos:pos+4] == bytes(4), "branch")
        struct.pack_into("<i", placed, pos, va + add - (START + pos))
    require(bytes(placed) == target, "placed bytes")
    return bytes(placed)


def main():
    image = load_target()
    print("node #115", SHA256, "resume slot", hex(context(image)))
    names, raw, rel, frame = build()
    require((names, raw, rel, frame) == build(), "repeated build")
    check_frame(frame, image.frame(START))
    target = image.body(START, 239)
    placed = place(raw, rel, target)
    print(hex(START), names[0], "raw", sum(x == y for x, y in zip(raw, target)),
          "fixed", len(raw)-4*len(rel), "placed", len(placed))
    print("CIE CFA LSDA equal", frame["sites"])
    for pos, kind, symbol, add in rel:
        print(pos, kind, symbol, add, hex(FIELDS[pos][-1]))
    _, other, other_rel, _ = build(True)
    require(other_rel == rel and other != raw, "split control")
    differences = [k for k in range(len(raw)) if raw[k] != other[k]]
    print("split 239 bytes rejected at", differences)
    record = dict(target=SHA256, va=START, name=names[0], raw=raw.hex(), raw_sha256=digest(raw),
                  placed_sha256=digest(placed), relocations=rel,
                  destinations=[v[-1] for v in FIELDS.values()],
                  frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()},
                  split=other.hex())
    for name, data in [("records.json", (json.dumps(record, indent=2, sort_keys=True)+"\n").encode()), ("placed.bin", placed)]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)


if __name__ == "__main__":
    main()
