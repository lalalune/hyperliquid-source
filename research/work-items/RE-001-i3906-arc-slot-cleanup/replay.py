"""Recompile the boxed slot array and check the two complete cleanup frames."""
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
         "-Ccodegen-units=16 -Clto=thin -Cllvm-args=-inline-threshold=300 "
         "-Csave-temps slot.rs").split()
ARC, FRAME = 0x5a8e5b0, 0x5a52890
RESUME = 0x63f0a50
GOT = {
    "release_body": (0x64e4f98, 0x5a8d7c0),
    "release_rows": (0x64e4fa0, 0x5a8b3e0),
    "release_plain": (0x64e4cb8, 0x5a8e7c0),
    "_rjem_sdallocx": (0x64df4a0, 0x635de30),
    "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup": (0x64df4c0, 0x1680cab),
}
LENGTH = {ARC: 416, FRAME: 142}
SITES = {ARC: [(113, 6, 267, 0), (119, 281, 0, 0), (400, 8, 410, 1)],
         FRAME: [(21, 9, 103, 0), (30, 112, 0, 0)]}


def digest(data):
    return sha256(data).hexdigest()


def build(source):
    result = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "slot.rs").write_bytes(source)
        subprocess.run(FLAGS, cwd=root, check=True)
        for path in sorted(root.glob("slot.slot.*.rcgu.o")):
            obj = Object(path.read_bytes())
            for names, sec, off, n in obj.functions():
                for name in names:
                    if name.startswith("_ZN5alloc4sync16Arc") and "9drop_slow" in name:
                        va = ARC
                    elif "slot..Frame" in name and "4drop17h" in name:
                        va = FRAME
                    else:
                        continue
                    require(va not in result and off == 0, "unique function")
                    raw, fields = obj.body(sec, off, n)
                    rel = [dict(offset=p, kind=k, symbol=obj.symbol(s), addend=a, width=4)
                           for p, (k, s, a) in sorted(obj.relocations(sec).items())]
                    require(fields == tuple((r["offset"], 4) for r in rel), "fields")
                    result[va] = name, raw, rel, obj.frame(sec, off)
    require(set(result) == {ARC, FRAME}, "two symbols")
    return result


def context(image):
    require(image.slots[0x64ebf98] == hex(ARC), "Arc slot")
    for pc in (0x5a3b045, 0x5a3b062, 0x5a3db0c):
        body = image.body(pc - 9, 15)
        require(body[:5] == bytes.fromhex("f048ff0875") and
                body[6:11] == bytes.fromhex("4889dfff15") and
                pc + 6 + struct.unpack_from("<i", body, 11)[0] == 0x64ebf98,
                "last strong reference")
    pos = image._offset(".plt", RESUME)
    require(image.data[pos:pos + 2] == b"\xff\x25", "resume stub")
    slot = RESUME + 6 + struct.unpack_from("<i", image.data, pos + 2)[0]
    sec = image.secs[".rela.plt"]
    data = image.data[sec["offset"]:sec["offset"] + sec["size"]]
    info, = [v for at, v, _ in struct.iter_unpack("<QQq", data) if at == slot]
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    require(info & 0xffffffff == 7 and symbols[info >> 32][0] == "_Unwind_Resume", "PLT")


def check_frame(va, frame, target):
    require(frame["sites"] == SITES[va], "LSDA sites")
    for key in ("range", "cie", "cfa", "personality", "lsda", "sites", "types", "filters"):
        require(frame[key] == target[key], key)


def place(image, va, raw, rel, cleanup):
    require(len(raw) == LENGTH[va] == image.fdes[va]["end"] - va, "extent")
    require(len(rel) == (11 if va == ARC else 5), "field count")
    linked = bytearray(raw)
    bindings = []
    for r in rel:
        pos, symbol = r["offset"], r["symbol"]
        if symbol in GOT:
            address, dest = GOT[symbol]
            require(image.slots[address] == hex(dest), "GOT target")
            opcode = b"\xff\x25" if (va, pos) in ((ARC, 248), (FRAME, 61), (FRAME, 91)) else b"\xff\x15"
            kind = 9
        else:
            require(symbol in (cleanup, "_Unwind_Resume"), "direct target")
            address = dest = FRAME if symbol == cleanup else RESUME
            opcode, kind = b"\xe8", 4
        require((r["kind"], r["addend"], r["width"]) == (kind, -4, 4), "field kind")
        require(linked[pos-len(opcode):pos+4] == opcode + bytes(4), "field template")
        struct.pack_into("<i", linked, pos, address - 4 - (va + pos))
        bindings.append({**r, "address": address, "destination": dest})
    require(linked == image.body(va, len(raw)), "placed bytes")
    return bytes(linked), bindings


def main():
    image = load_target()
    context(image)
    source = (HERE / "slot.rs").read_bytes()
    compiled = build(source)
    require(compiled == build(source), "repeated compilation")
    records = []
    files = {}
    print("node #115", SHA256, flush=True)
    for va in (ARC, FRAME):
        name, raw, fields, frame = compiled[va]
        check_frame(va, frame, image.frame(va))
        linked, bindings = place(image, va, raw, fields, compiled[FRAME][0])
        stats = compare(raw, image.body(va, len(raw)), fields)
        fixed = len(raw) - 4 * len(fields)
        require(stats["equal_non_relocation_bytes"] == fixed, "fixed bytes")
        print(hex(va), name, "raw", stats["raw_equal_bytes"], "fixed", fixed, "placed", len(raw), flush=True)
        print("CIE CFA LSDA agree", frame["sites"], flush=True)
        for b in bindings:
            print(b["offset"], b["symbol"], hex(b["address"]), hex(b["destination"]), flush=True)
        records.append(dict(start=va, end=va+len(raw), symbol=name, raw=raw.hex(),
                            raw_sha256=digest(raw), placed_sha256=digest(linked),
                            raw_equal=stats["raw_equal_bytes"], fixed_equal=fixed, fields=bindings,
                            frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}))
        if va == ARC:
            files["placed.bin"] = linked
    wrong = build(source.replace(b'extern "C" {\n    fn release_rows', b'extern "C-unwind" {\n    fn release_rows'))
    sizes = [len(wrong[va][1]) for va in (ARC, FRAME)]
    require(sizes == [432, 148], "unwind control")
    print("Rejected unwind-capable rows and plain releases", sizes, flush=True)
    doc = dict(target_sha256=SHA256, source_sha256=digest(source), compiler=FLAGS, records=records)
    files["records.json"] = (json.dumps(doc, indent=2) + "\n").encode()
    for name, data in files.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)


if __name__ == "__main__":
    main()
