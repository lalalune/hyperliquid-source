"""RE-010. Rebuild the two settle-outcome bodies and compare them with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/settle-outcome"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
GOT, PC, PLT = base.GOT, base.PC, base.PLT
TEXT = b"invalid settlement price"
ONE = struct.pack("<d", 1.0)


def fields(settle, name):
    return {
        0x90: (PC, -4, 0x4592b0, ONE[:4], "1.0"),
        0xb7: (GOT, -4, 0x64e7de8, 0x3c08e50, "Questions8fallback"),
        0xea: (PLT, -4, settle, None, name),
        0x128: (PLT, -4, settle, None, name),
        0x157: (PC, -4, 0x92a3be, TEXT[:4], "error text"),
        0x1fd: (GOT, -4, 0x64df4a0, 0x635de30, "sdallocx"),
        0x21d: (PC, -4, 0x64aa4e8, None, "impl_outcome.rs:355:50"),
        0x228: (GOT, -4, 0x64e4ea8, 0x4524e40, "diagnostic"),
        0x288: (PLT, -4, 0x51d3200, None, "insert_user"),
        0x2b6: (GOT, -4, 0x64df4a0, 0x635de30, "sdallocx"),
        0x2be: (PLT, -4, 0x63f0a50, None, "_Unwind_Resume")}


base.BODIES["a"] = (0x55d4150, 0x55d4412, "16settle_outcome_a17h", fields(0x5552cc0, "settle_books_a"))
base.BODIES["b"] = (0x55d4420, 0x55d46e2, "16settle_outcome_b17h", fields(0x5551d00, "settle_books_b"))
KEYS = "a", "b"


def build(name):
    out = WORK / name
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out,
                    "--", "-Csave-temps"], check=True, cwd=ROOT, stderr=subprocess.DEVNULL)
    objects = [p.read_bytes() for p in (out / "release/deps").glob("settle_outcome-*.rcgu.o")]
    return {key: base.function(objects, base.BODIES[key][2]) for key in KEYS}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    relative = image.relative()
    for address, want in ((0x92a3be, TEXT), (0x4592b0, ONE)):
        at = image.offset(address)
        base.require(image.blob[at:at + len(want)] == want, "target constant")
    base.require(image.location(0x64aa4e8, relative) == ("l1/src/exchange/impl_outcome.rs", 355, 50), "location")
    built = build("a")
    base.require(built == build("b"), "second build differs")
    rows, code = [], b""
    for key in KEYS:
        start, end = base.BODIES[key][:2]
        base.require(image.exact_fde(start) == (start, end), "FDE")
        at = image.offset(start)
        linked = image.blob[at:at + end - start]
        body, operands = built[key]
        # The shared check reads four bytes of a constant; these are longer.
        data = {op[0]: op[4] for op in operands}
        base.require(data[0x90][:8] == ONE and data[0x157][:24] == TEXT, "source constant")
        bindings, masks, metrics = base.bind(key, body, operands, linked, image, relative)
        counts = base.controls(key, body, operands, linked, image, relative)
        rows.append({"name": key, "start": start, "end": end, "source_offset": len(code),
                     "source_body_sha256": base.digest(body), "target_body_sha256": base.digest(linked),
                     "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                     "comparison": metrics, "corruptions_rejected": counts})
        code += body
        print(hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside operands,", counts)
    proof = {"target_sha256": base.TARGET, "rustc": "1.95.0", "records": rows}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", code.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        base.require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
