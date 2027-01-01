"""Independent object comparison and relocation binding for the nonce wrappers."""
from hashlib import sha256
from pathlib import Path
import argparse
import json
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
PREVIOUS = HERE.parent / "RE-007-node115-risk-exchange-vaults-logic-wave2-byte-matches/stubs.rs"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, require
from census import object_functions
from compare import object_operands

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRIES = ((0x2c766e0, 0xb40), (0x560dbb0, 0x16b0), (0x560dca0, 0xb40))
CALLS = ((68, "lookup_exchange_entry", 0x64e7ee8, 0x3be7e80),
         (110, "dispatch_exchange_entry", 0x64e7ef0, 0x4228310))


def compile_probe(path):
    path.mkdir(parents=True, exist_ok=True)
    flags = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
    stubs, obj = path / "libstubs.rlib", path / "nonce_layout.o"
    subprocess.run([*flags, "--crate-type=rlib", "-Cembed-bitcode=no", "-o", stubs, PREVIOUS],
                   cwd=ROOT, check=True)
    subprocess.run([*flags, "--crate-type=bin", "-Crelocation-model=pie", "-Ccodegen-units=1",
                    "--extern", f"stubs={stubs}", "--emit=obj", "-o", obj, HERE / "nonce_layout.rs"],
                   cwd=ROOT, check=True)
    return obj.read_bytes()


def bind(image, obj, symbol, rebuilt, linked, start):
    masks, bindings = [], []
    for actual, want in zip(object_operands(obj, symbol), CALLS, strict=True):
        off, kind, addend, label, _ = actual
        at, name, slot, callee = want
        require((off, kind, addend) == (at, 9, -4) and name in label, "wrong GOTPCREL")
        require(linked[off - 2:off] == b'\xff\x15', "wrong indirect call")
        dest = start + off + 4 + struct.unpack_from('<i', linked, off)[0]
        require(dest == slot and image.relative()[dest] == callee, "wrong linked callee")
        masks.append({"offset": off, "kind": kind, "addend": addend, "width": 4})
        bindings.append({"symbol": name, "slot": hex(dest), "callee": hex(callee)})
    metrics = compare(rebuilt, linked, masks)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return masks, bindings, metrics


def verify(image, obj):
    bodies = {}
    for symbols, code, relocs in object_functions(obj):
        if not any("5admit17h" in symbol for symbol in symbols):
            continue
        symbol, = symbols
        require(code[28:31] == bytes.fromhex("488b86"), "attempts load")
        disp = struct.unpack_from('<I', code, 31)[0]
        require(disp not in bodies and len(relocs) == 2, "ambiguous source layout")
        bodies[disp] = (symbol, code)
    require(set(bodies) == {0xb40, 0x16b0}, "missing source layout")
    rebuilt = b"".join(code for _, code in (bodies[0xb40], bodies[0x16b0]))
    records = []
    for start, layout in ENTRIES:
        symbol, code = bodies[layout]
        _, end = image.exact_fde(start)
        require(end - start == len(code) == 233, "extent")
        at = image.offset(start)
        linked = image.blob[at:at + 233]
        require(linked[-1] == 0xc3, "return")
        masks, bindings, metrics = bind(image, obj, symbol, code, linked, start)
        for off, reason in ((31, "instruction mismatch"), (68, "wrong linked callee"),
                            (110, "wrong linked callee"), (140, "instruction mismatch")):
            bad = bytearray(linked)
            bad[off] ^= 1
            try:
                bind(image, obj, symbol, code, bad, start)
            except ValueError as exc:
                require(str(exc) == reason, "unexpected rejection")
            else:
                raise ValueError("counter or callee corruption escaped")
        records.append({"start": start, "end": end, "attempts": hex(layout),
                        "source_offset": rebuilt.index(code), "source_body_sha256": digest(code),
                        "target_body_sha256": digest(linked), "target_hex": linked.hex(),
                        "relocations": masks, "bindings": bindings, "comparison": metrics})
    return {"target_sha256": TARGET, "abi_stubs_sha256": sha256(PREVIOUS.read_bytes()).hexdigest(),
            "controls_rejected": 12, "records": records}, rebuilt


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    proof = verify(image, compile_probe(WORK / "abi-a"))
    require(proof == verify(image, compile_probe(WORK / "abi-b")), "second build differs")
    records, code = proof
    for name, value in (("bindings.json", json.dumps(records, indent=2, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if args.save:
            (HERE / name).write_text(value + "\n")
        require((HERE / name).read_text() == value + "\n", "archived comparison changed")
    for row in records["records"]:
        m = row["comparison"]
        print(hex(row["start"]), "raw", m["raw_equal_bytes"], "/ 233, outside GOTPCREL",
              m["equal_non_relocation_bytes"], "/ 225")
    print("Two builds agree. Rejected 12 counter and call-target mutations.")


if __name__ == "__main__":
    main()
