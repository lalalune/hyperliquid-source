"""RE-010. Operand-level comparison of the guard's asset conversion helper."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, require
from census import object_functions
from compare import object_operands

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x4217e60, 0x4217f8b
CALLS = {0x4d: ("__udivti3", 0x64dfaf8, 0x63efec0),
         0x11a: ("unwrap_failed", 0x64df830, 0x1680c10),
         0x127: ("unwrap_failed", 0x64df830, 0x1680c10)}
LOCATIONS = {0x114: (0x6476a48, 1206, 57), 0x121: (0x64768d8, 119, 33)}


def compile_probe(path):
    lib = WORK / "build/release"
    source = (HERE / "rounded.rs").relative_to(ROOT)
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--emit=obj", "-Coverflow-checks=yes",
                    "-Ccodegen-units=1", "--crate-type=lib", "-Copt-level=3",
                    "--remap-path-prefix", f"{source.parent}/l1=l1", "--extern",
                    f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps", source, "-o", path],
                   cwd=ROOT, check=True)
    obj = path.read_bytes()
    (symbols, body, relocs), = (row for row in object_functions(obj)
                               if any("7rounded17h" in s for s in row[0]))
    symbol, = symbols
    require(len(relocs) == 5, "object relocation count")
    return body, object_operands(obj, symbol)


def bind(image, linked, body, operands):
    masks, bindings = [], []
    for offset, operand in zip(sorted([*CALLS, *LOCATIONS]), operands, strict=True):
        off, kind, addend, symbol, local = operand
        require(off == offset and addend == -4, "offset or addend")
        dest = START + off + 4 + struct.unpack_from("<i", linked, off)[0]
        if off in CALLS:
            name, slot, callee = CALLS[off]
            require(kind == 9 and name in symbol and linked[off - 2:off] == b'\xff\x15', "call")
            require(dest == slot and image.relative()[dest] == callee, "destination")
            bindings.append({"offset": off, "symbol": name, "slot": hex(dest), "callee": hex(callee)})
        else:
            address, line, column = LOCATIONS[off]
            require(kind == 2 and linked[off - 3:off] == b'\x48\x8d\x3d', "location load")
            require(dest == address, "destination")
            location = image.location(dest, image.relative())
            require(location == ("l1/src/spot_meta.rs", line, column), "location data")
            length, row, col = struct.unpack_from("<QII", local, 8)
            path = "l1/src/spot_meta.rs"
            require(length == len(path), "source path length")
            bindings.append({"offset": off, "address": hex(dest), "target": location,
                             "source": [path, row, col], "data_equal": (path, row, col) == location})
        masks.append({"offset": off, "kind": kind, "addend": addend, "width": 4})
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instruction")
    return masks, bindings, metrics


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    require(image.exact_fde(START) == (START, END), "FDE")
    at = image.offset(START)
    linked = image.blob[at:at + END - START]
    call = image.offset(0x3693b8e)
    require(image.blob[call] == 0xe8 and 0x3693b93 + struct.unpack_from("<i", image.blob, call + 1)[0]
            == START, "guard call")
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", WORK / "build", "-j3"],
                   cwd=ROOT, check=True)
    body, operands = compile_probe(WORK / "rounded-a.o")
    require((body, operands) == compile_probe(WORK / "rounded-b.o"), "second build differs")
    masks, bindings, metrics = bind(image, linked, body, operands)
    controls = {}
    for off in [0x0a, 0x24, 0x29, 0x5a, 0xa2, 0xf4, *CALLS, *LOCATIONS]:
        bad = bytearray(linked)
        bad[off] ^= 1
        try:
            bind(image, bad, body, operands)
        except ValueError as exc:
            reason = "destination" if off in CALLS or off in LOCATIONS else "instruction"
            require(str(exc) == reason, "wrong rejection")
            controls[hex(off)] = reason
        else:
            raise ValueError("undetected mutation at " + hex(off))
    record = {"start": START, "end": END, "target_body_sha256": digest(linked), "target_hex": linked.hex(),
              "source_offset": 0, "source_body_sha256": digest(body), "bindings": bindings,
              "relocations": masks, "comparison": metrics}
    proof = {"target_sha256": TARGET, "records": [record], "corruptions_rejected": controls}
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)
    print("Two builds agree", metrics)
    print("Corruptions rejected", len(controls))


if __name__ == "__main__":
    main()
