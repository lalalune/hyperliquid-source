"""Offline reconstruction of the node #115 traced worker destructor."""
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
SHIM = Path("research/work-items") / "RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs"
START, SIZE, STAGE = 0x15dcde0, 338, 0x15dd140
FREE, RESUME = 0x64df4a0, 0x63f0a50
FLAGS = ("rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu "
         "--crate-type=cdylib -O -Coverflow-checks=yes --emit=obj").split()
COLD = "-Cllvm-args=-inline-cold-callsite-threshold="
SLOW, PANIC = 0x64dfe18, 0x64df4c0
DEST = {"slow": SLOW, "_rjem_sdallocx": FREE, "_Unwind_Resume": RESUME,
        "panic_in_cleanup": PANIC, "Task": 0x15dbdd0,
        "Reporter": 0x15db990, "Box": 0x15e7650}
BINDINGS = [(69, "slow"), (90, "_rjem_sdallocx"), (134, "_rjem_sdallocx"),
            (142, "Task"), (210, "_rjem_sdallocx"), (244, "slow"),
            (265, "_rjem_sdallocx"), (278, "Reporter"), (296, "Box"),
            (304, "_Unwind_Resume"), (320, "Reporter"), (328, "_Unwind_Resume"),
            (334, "panic_in_cleanup")]


def label(name):
    if name.startswith("_ZN51_$LT$app..Task$u20$as$u20$core..ops..drop..Drop$GT$4drop"):
        return "Task"
    if "drop_in_place$LT$alloc..boxed..Box" in name and "FnOnce" in name and "String" in name:
        return "Reporter"
    if name.startswith("_ZN72_$LT$alloc..boxed..Box") and "drop..Drop$GT$4drop" in name:
        return "Box"
    if name.endswith("panicking16panic_in_cleanup"):
        return "panic_in_cleanup"
    return name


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
                             if any("drop_in_place$LT$app..outer.." in s for s in f[0])]
    require(off == 0, "section start")
    b, fields = obj.body(sec, off, n)
    rel = [(p, k, obj.symbol(j), add) for p, (k, j, add) in sorted(obj.relocations(sec).items())]
    require(fields == tuple((p, 4) for p, *_ in rel), "relocation widths")
    return names, b, rel, obj.frame(sec, off)


def context(im, cells=(0x15e4be0, 0x15e5490), start=START, stage=STAGE):
    for addr in cells:
        b = im.body(addr, 346)
        require(im.frame(addr)["range"] == 346, "task cell")
        require(b[31:48] == bytes.fromhex("8b433083f801740f85c07559488d7b38e8"), "pending stage")
        require(addr + 52 + struct.unpack_from("<i", b, 48)[0] == start, "direct drop")
        require((47, 5, 236, 0) in im.frame(addr)["sites"], "drop cleanup")
        require((25, 6, 241, 0) in im.frame(addr)["sites"], "prior cleanup")
        require(b[244:249] == bytes.fromhex("488d7b30e8"), "stage address")
        require(addr + 253 + struct.unpack_from("<i", b, 249)[0] == stage, "unwind drop")
    b = im.body(stage, 138)
    require(b[5:26] == bytes.fromhex("8b0783f801741285c0755e4883c7085b415e415fe9"), "stage tag")
    require(stage + 30 + struct.unpack_from("<i", b, 26)[0] == start, "pending tail")
    require(im.slots[SLOW] == "0x15c33a0" and im.slots[PANIC] == "0x1680cab", "slow paths")
    require(im.slots[FREE] == "0x635de30", "allocator slot")
    pos = im._offset(".plt", RESUME)
    require(im.data[pos:pos+2] == b"\xff\x25", "resume stub")
    slot = RESUME + 6 + struct.unpack_from("<i", im.data, pos + 2)[0]
    sec = im.secs[".rela.plt"]
    data = im.data[sec["offset"]:sec["offset"] + sec["size"]]
    info, = [v for at, v, add in struct.iter_unpack("<QQq", data) if at == slot and add == 0]
    names = list(im._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 7 and names[info >> 32][0] == "_Unwind_Resume", "resume PLT")
    return stage, slot


def check_frame(frame, target):
    for k in ("range", "cie", "personality", "lsda", "sites", "types", "filters"):
        require(frame[k] == target[k], k)
    require(frame["cfa"] == target["cfa"], "CFA")
    require(len(frame["sites"]) == 9 and frame["sites"][3] == (138, 8, 308, 0), "task cleanup")


def place(raw, fields, target):
    require(len(raw) == len(target) == SIZE, "complete function")
    code = bytearray(raw)
    symbols = {}
    for (pos, kind, name, add), (offset, key) in zip(fields, BINDINGS, strict=True):
        dest = DEST[key]
        got = dest in (FREE, SLOW, PANIC)
        require(pos == offset and kind == (9 if got else 4) and add == -4, "operand")
        require(label(name) == key and symbols.setdefault(key, name) == name, "callee")
        op = (b"\xff\x25" if pos == 210 else b"\xff\x15") if got else b"\xe8"
        require(raw[pos-len(op):pos+4] == op + bytes(4), "operand template")
        struct.pack_into("<i", code, pos, dest + add - (START + pos))
    require(code == target, "placed code")
    return bytes(code)


def main():
    im = load_target()
    table, slot = context(im)
    print("node #115", SHA256, "cleanup stage", hex(table), "resume", hex(slot), flush=True)
    target = im.body(START, SIZE)
    controls = []
    for opts, n in (([COLD+"25"], 327), ([COLD+"100"], 369)):
        _, b, _, _ = build(opts)
        require(len(b) == n, "control length")
        controls.append([opts, n, digest(b)])
        print("rejected", opts, n, digest(b), flush=True)
    names, raw, fields, frame = build([COLD+"50"])
    require((names, raw, fields, frame) == build([COLD+"50"]), "repeated build")
    check_frame(frame, im.frame(START))
    linked = place(raw, fields, target)
    print(hex(START), names[0], "raw", sum(x == y for x, y in zip(raw, target)),
          "fixed", SIZE-4*len(fields), "placed", len(linked), flush=True)
    for pos, kind, name, add in fields:
        print(pos, kind, name, hex(DEST[label(name)]), add, linked[pos:pos+4].hex(), flush=True)
    print("LSDA", frame["sites"], "CFA exact", flush=True)
    rec = dict(target=SHA256, start=START, end=START+SIZE, symbol=names[0],
               raw=raw.hex(), raw_sha256=digest(raw), placed_sha256=digest(linked),
               bindings=DEST, relocations=fields, controls=controls, frame=frame)
    text = json.dumps(rec, indent=2, default=bytes.hex) + "\n"
    for f, data in (("placed.bin", linked), ("records.json", text.encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE / f).write_bytes(data)
        require((HERE / f).read_bytes() == data, f)


if __name__ == "__main__":
    main()
