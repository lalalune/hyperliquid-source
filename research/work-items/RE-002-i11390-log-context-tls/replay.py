"""Static Linux x86-64 comparison for the lazy log context initializer."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path.cwd() / "tools"))
from byte_progress import compare, relaxation_bytes
from unwind_compare_115 import Object, SHA256, load_target, require

HERE = Path(__file__).resolve().parent
VA, SIZE = 0x4752e40, 297
FLAGS = ("rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu "
         "--crate-type=cdylib --emit=obj -Copt-level=3 -Coverflow-checks=yes "
         "-Ccodegen-units=16 -Clto=thin -Cllvm-args=-inline-threshold=225 "
         "-Cllvm-args=-inline-cold-callsite-threshold=10 -Csave-temps context.rs").split()
GD = bytes.fromhex("66488d3d00000000666648e800000000")
LE = bytes.fromhex("64488b042500000000488d80")
# Offset, relocation kind, addend, symbol substring, symbol or GOT base.
BINDINGS = (
    (169, 2, -4, "anon.", 0x6495758),
    (180, 2, 12, "anon.", 0x6495758),
    (207, 4, -4, "hashbrown..raw..RawTable", 0x47426e0),
    (223, 2, -4, "thread_local6native4lazy7destroy", 0x4752fe0),
    (232, 9, -4, "destructors10linux_like8register", 0x64e0510),
    (256, 4, -4, "16get_or_init_slow", 0x4752de0),
    (275, 2, -4, "anon.", 0x7dfbaa),
    (282, 2, -4, "anon.", 0x6495740),
    (293, 9, -4, "panicking5panic", 0x64df730),
)


def digest(data):
    return sha256(data).hexdigest()


def literal(obj, index):
    _, _, section, offset, n = obj.syms[index]
    require(section > 0 and n > 0, "defined data symbol")
    return obj.section(section)[offset:offset+n]


def constants(obj, index):
    _, _, section, offset, n = obj.syms[index]
    raw = literal(obj, index)
    links = {}
    for pos, (kind, child, addend) in obj.relocations(section).items():
        if offset <= pos < offset+n:
            require(kind == 1 and addend == 0, "R_X86_64_64 data reference")
            links[str(pos-offset)] = literal(obj, child).hex()
    return dict(raw=raw.hex(), links=links)


def build(flags):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "context.rs").write_bytes((HERE / "context.rs").read_bytes())
        subprocess.run(flags, cwd=root, check=True)
        results = []
        for path in root.glob("context.context.*.rcgu.o"):
            obj = Object(path.read_bytes())
            for names, sec, off, n in obj.functions():
                if n <= 100 or not any("16get_or_init_slow" in name for name in names):
                    continue
                raw, _ = obj.body(sec, off, n)
                require(off == 0, "section start")
                rel, data = [], {}
                for p, (k, s, a) in sorted(obj.relocations(sec).items()):
                    row = dict(offset=p, kind=k, addend=a, width=4, symbol=obj.symbol(s))
                    if k == 19:
                        row["relaxation"] = "tlsgd-gd-le"
                    if k == 2 and row["symbol"].startswith("anon."):
                        data[str(p)] = constants(obj, s)
                    rel.append(row)
                results.append((names[0], raw, rel, data, obj.frame(sec, off)))
        result, = results
        return result


def witness(image):
    # Different caller and destination register, same inner helper.
    code = image.body(0x4747b2b, 26)
    require(code[:12] == bytes.fromhex("64488b3c2500000000488dbf")
            and code[16:22] == bytes.fromhex("4989f731f6e8")
            and 0x4747b45 + struct.unpack_from("<i", code, 22)[0] == 0x4752de0,
            "independent HashMap call")
    disp = struct.unpack_from("<i", code, 12)[0]
    require(disp == -0x450 and image.body(0x4747a80, 13) ==
            bytes.fromhex("49c7c6") + code[12:16] + bytes.fromhex("6441807e1000"), "TLS state")
    return disp


def context(image):
    require(image.fdes[VA]["end"] == VA+SIZE and image.slots[0x6494600] == "0x47381a0",
            "log context accessor")
    code = image.body(0x47381a0, 48)
    require(code[36:44] == bytes.fromhex("488dbfe8faffffe9") and
            0x47381d0 + struct.unpack_from("<i", code, 44)[0] == VA, "outer slot and tail jump")
    destructor = image.body(0x4752fe0, 37)
    require(destructor[5:9] == bytes.fromhex("c6473802") and destructor[17] == 0xe8 and
            0x4752ff6 + struct.unpack_from("<i", destructor, 18)[0] == 0x47426e0, "destructor")
    require(image.slots[0x64e0510] == "0x5ca0d20" and image.slots[0x64df730] == "0x1680e60",
            "destructor registration and panic")


def check_data(image, data):
    require(data["169"] == data["180"] and set(data) == {"169", "180", "275", "282"},
            "data fields")
    for pos, addr, n, leaf, leaf_size in (
        ("169", 0x6495758, 32, 0x450150, 16),
        ("275", 0x7dfbaa, 40, None, 0),
        ("282", 0x6495740, 24, 0x43edd6, 95),
    ):
        value = data[pos]
        start = image._offset(".data.rel.ro" if leaf else ".rodata", addr)
        require(bytes.fromhex(value["raw"]) == image.data[start:start+n], "literal")
        if not leaf:
            require(not value["links"], "unexpected data relocation")
            continue
        require(set(value["links"]) == {"0"} and image.slots[addr] == hex(leaf), "literal link")
        at = image._offset(".rodata", leaf)
        source = bytes.fromhex(value["links"]["0"])
        if pos == "282":
            require(source.endswith(b"/sys/thread_local/native/lazy.rs\0"), "panic source")
            source = source[:-1]
        require(source == image.data[at:at+leaf_size], "pointed-to bytes")


def check_frame(frame, target):
    for key in ("range", "cie", "cfa", "personality", "lsda", "sites", "types", "filters"):
        require(frame[key] == target[key], key)
    require(frame["range"] == SIZE and frame["lsda"] is None, "TLS frame")


def place(raw, fields, disp):
    require(len(raw) == SIZE and len(fields) == 11, "extent")
    gd, plt = fields[:2]
    require((gd["offset"], gd["kind"], gd["addend"], gd["width"]) == (95, 19, -4, 4)
            and gd.get("relaxation") == "tlsgd-gd-le" and "RandomState3new4KEYS" in gd["symbol"],
            "TLSGD binding")
    require((plt["offset"], plt["kind"], plt["addend"], plt["width"], plt["symbol"]) ==
            (103, 4, -4, 4, "__tls_get_addr"), "TLS resolver")
    require(raw[91:107] == GD and disp == -0x450, "TLS template")
    linked = bytearray(raw)
    linked[91:107] = LE + struct.pack("<i", disp)
    require(relaxation_bytes(raw, linked, 95, 19, "tlsgd-gd-le") ==
            set(range(91, 95)) | set(range(99, 103)), "psABI relaxation")
    require(fields[2]["symbol"] == fields[3]["symbol"], "one empty map")
    for r, (p, kind, a, symbol, base) in zip(fields[2:], BINDINGS, strict=True):
        require((r["offset"], r["kind"], r["addend"], r["width"]) == (p, kind, a, 4)
                and symbol in r["symbol"] and raw[p:p+4] == bytes(4), "binding")
        struct.pack_into("<i", linked, p, base+a-(VA+p))
    return bytes(linked)


def main():
    image = load_target()
    context(image)
    disp = witness(image)
    compiled = build(FLAGS)
    require(compiled == build(FLAGS), "repeat build")
    name, raw, fields, data, frame = compiled
    check_data(image, data)
    check_frame(frame, image.frame(VA))
    target = image.body(VA, SIZE)
    placed = place(raw, fields, disp)
    counts = compare(raw, target, fields)
    require(placed == target and counts["raw_equal_bytes"] == 252 and
            counts["equal_non_relocation_bytes"] == counts["non_relocation_bytes"] == 245,
            "placement")
    wrong = [f.replace("callsite-threshold=10", "callsite-threshold=25") for f in FLAGS]
    require(len(build(wrong)[1]) == 306, "control")
    print("node #115", SHA256, hex(VA), name)
    print("raw 252/297 fixed 245/245 placed 297/297", digest(placed))
    print("CIE and CFA agree, no LSDA")
    print("HashMap witness 0x4747b2b", hex(disp), "outer slot -0x518")
    print("tlsgd-gd-le", GD.hex(), placed[91:107].hex())
    for p, k, a, role, base in BINDINGS:
        print(p, k, a, role, hex(base), placed[p:p+4].hex())
    print("Rejected cold callsite threshold 25, 306 bytes")
    record = dict(target_sha256=SHA256, source_sha256=digest((HERE / "context.rs").read_bytes()),
                  compiler=FLAGS, start=VA, end=VA+SIZE, symbol=name, fields=fields,
                  raw=raw.hex(), raw_sha256=digest(raw), placed_sha256=digest(placed),
                  tls_offset=disp, tls_witness=0x4747b2b, bindings=BINDINGS, data=data,
                  frame={k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()})
    for filename, blob in (("placed.bin", placed), ("records.json", (json.dumps(record, indent=2, sort_keys=True)+"\n").encode())):
        if sys.argv[1:] == ["--write"]:
            (HERE / filename).write_bytes(blob)
        require((HERE / filename).read_bytes() == blob, filename)


if __name__ == "__main__":
    main()
