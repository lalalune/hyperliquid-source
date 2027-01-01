"""Offline reconstruction of the node #115 rejection destructor."""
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
SHIM = HERE.parent / "RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs"
START, SIZE, PARENT = 0x2f08cc0, 252, 0x2f07400
FREE, RESUME = 0x64df4a0, 0x63f0a50
FLAGS = ("rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu "
         "--crate-type=cdylib -O -Coverflow-checks=yes --emit=obj").split()
LOCAL = "-Cllvm-args=-simplifycfg-hoist-common=false"
COLD = "-Cllvm-args=-inline-cold-callsite-threshold=100"
RELOCS = [(183, 9, "_rjem_sdallocx", -4), (240, 9, "_rjem_sdallocx", -4),
          (248, 4, "_Unwind_Resume", -4)]


def digest(b):
    return sha256(b).hexdigest()


def build(options):
    shim = SHIM.read_bytes()
    require(digest(shim) == "b4a57ed778d6fa57398f2b1530db136956a633238fb1a5e30628b3ecd24586c4", "shim")
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "app.rs").write_bytes((HERE / "app.rs").read_bytes())
        (d / "jem_shim.rs").write_bytes(shim)
        subprocess.run([*FLAGS, *options, "app.rs"], cwd=d, check=True)
        obj = Object((d / "app.o").read_bytes())
    (names, sec, off, n), = [f for f in obj.functions()
                             if any("drop_in_place$LT$app..Kind$GT$" in s for s in f[0])]
    require(off == 0, "section start")
    b, fields = obj.body(sec, off, n)
    rel = [(p, k, obj.symbol(j), add) for p, (k, j, add) in sorted(obj.relocations(sec).items())]
    require(fields == tuple((p, 4) for p, *_ in rel), "relocation widths")
    return names, b, rel, obj.frame(sec, off)


def context(im):
    body = im.body(PARENT, 325)
    require(body[8:11] == bytes.fromhex("4889f3"), "stored argument")
    require(body[0x34:0x44] == bytes.fromhex("488d0dd5c073fd486314914801caffe2"), "dispatch")
    table = PARENT + 0x3b + struct.unpack_from("<i", body, 0x37)[0]
    offsets = struct.unpack_from("<4i", im.data, im._offset(".rodata", table))
    require([table + x - PARENT for x in offsets] == [68, 97, 74, 80], "jump table")
    require(body[68:101] == bytes.fromhex(
        "66bda601eb1b66bd9f01eb15a801b890010000bd9d0100000f45e8eb0466bd9001"), "status paths")
    for pos in (202, 306):
        require(body[pos-3:pos+1] == bytes.fromhex("4889dfe8"), "forwarded object")
        require(PARENT + pos + 5 + struct.unpack_from("<i", body, pos+1)[0] == START, "drop target")
    require((303, 8, 319, 1) in im.frame(PARENT)["sites"], "nested cleanup")
    require(im.slots[FREE] == "0x635de30", "allocator slot")
    pos = im._offset(".plt", RESUME)
    require(im.data[pos:pos+2] == b"\xff\x25", "resume stub")
    slot = RESUME + 6 + struct.unpack_from("<i", im.data, pos + 2)[0]
    sec = im.secs[".rela.plt"]
    data = im.data[sec["offset"]:sec["offset"] + sec["size"]]
    info, = [v for at, v, add in struct.iter_unpack("<QQq", data) if at == slot and add == 0]
    names = list(im._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 7 and names[info >> 32][0] == "_Unwind_Resume", "resume PLT")
    return table, slot


def check_frame(frame, target):
    for k in ("range", "cie", "personality", "lsda", "sites", "types", "filters"):
        require(frame[k] == target[k], k)
    require(frame["cfa"] == target["cfa"] + bytes(4), "four trailing DW_CFA_nop")
    require(frame["sites"][:4] == [(66, 5, 195, 0), (89, 5, 199, 0),
                                   (112, 5, 197, 0), (135, 5, 193, 0)], "landing pads")


def place(raw, fields, target):
    require(len(raw) == len(target) == SIZE, "complete function")
    require(list(map(tuple, fields)) == RELOCS, "binding metadata")
    code = bytearray(raw)
    for (pos, _, _, add), op, dest in zip(RELOCS, (b"\xff\x25", b"\xff\x15", b"\xe8"),
                                         (FREE, FREE, RESUME), strict=True):
        require(raw[pos-len(op):pos+4] == op + bytes(4), "operand template")
        struct.pack_into("<i", code, pos, dest + add - (START + pos))
    require(code == target, "placed code")
    return bytes(code)


def main():
    im = load_target()
    table, slot = context(im)
    print("node #115", SHA256, "status table", hex(table), "resume", hex(slot))
    target = im.body(START, SIZE)
    controls = []
    for opts, n in (([], 210), ([LOCAL], 221), ([COLD], 241)):
        _, b, _, _ = build(opts)
        require(len(b) == n, "control length")
        controls.append([opts, n, digest(b)])
        print("rejected", opts, n, digest(b))
    names, raw, fields, frame = build([LOCAL, COLD])
    require((names, raw, fields, frame) == build([LOCAL, COLD]), "repeated build")
    check_frame(frame, im.frame(START))
    linked = place(raw, fields, target)
    print(hex(START), names[0], "raw", sum(x == y for x, y in zip(raw, target)),
          "fixed", SIZE-4*len(fields), "placed", len(linked))
    for pos, kind, name, add in fields:
        print(pos, kind, name, add, linked[pos:pos+4].hex())
    print("LSDA", frame["sites"], "CFA extra nops", 4)
    rec = dict(target=SHA256, start=START, end=START+SIZE, symbol=names[0],
               raw=raw.hex(), raw_sha256=digest(raw), placed_sha256=digest(linked),
               relocations=fields, controls=controls, frame=frame)
    text = json.dumps(rec, indent=2, default=bytes.hex, sort_keys=True) + "\n"
    for f, data in (("placed.bin", linked), ("records.json", text.encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE / f).write_bytes(data)
        require((HERE / f).read_bytes() == data, f)


if __name__ == "__main__":
    main()
