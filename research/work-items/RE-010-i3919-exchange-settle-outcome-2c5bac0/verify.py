# Check the 0x2c5bac0 insertion finding and its non-matching Rust probes.
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/settle-outcome-2c5bac0"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
TARGET = base.TARGET
START, END = 0x2C5BAC0, 0x2C5BE8E
MARKER = "16settle_outcome_a17h"


def destination(body, offset, instruction_size, operand_offset, start=START):
    displacement = struct.unpack_from("<i", body, offset + operand_offset)[0]
    return start + offset + instruction_size + displacement


def target_observations(image, linked):
    # Binary observations, separated from source-level inferences in README.
    base.require(image.exact_fde(START) == (START, END), "target FDE")
    base.require(len(linked) == 974, "target extent")
    base.require(linked[10:17] == bytes.fromhex("4881ec28010000"), "target stack reservation")
    calls = {0xEA: 0x2C20A90, 0x128: 0x2C20A90, 0x393: 0x26DC590, 0x3C9: 0x63F0A50}
    for offset, wanted in calls.items():
        base.require(linked[offset] == 0xE8, "target call opcode")
        base.require(destination(linked, offset, 5, 1) == wanted, "target direct callee")
    rip_data = {0xB6: (6, 2, 0x64E7DE8), 0x156: (7, 3, 0x60E7A4),
                0x231: (6, 2, 0x64E4EA8), 0x2AB: (7, 3, 0x64DFB50)}
    for offset, (size, operand, wanted) in rip_data.items():
        base.require(destination(linked, offset, size, operand) == wanted, "target RIP binding")
    at = image.offset(0x60E7A4)
    base.require(image.blob[at:at + 24] == b"invalid settlement price", "target error text")
    base.require(image.exact_fde(0x26DC590) == (0x26DC590, 0x26DC6A5), "vacant insertion FDE")
    # The already matched 706-byte copy outlines the entire map insertion instead.
    other = image.blob[image.offset(0x55D4150):image.offset(0x55D4150) + 706]
    base.require(destination(other, 0x287, 5, 1, 0x55D4150) == 0x51D3200, "matched-copy insertion contrast")
    return {"start": START, "end": END, "bytes": 974, "stack_reservation": 296,
            "settlement_calls": ["0x2c5bbaa", "0x2c5bbe8"],
            "vacant_insert_entry_call": "0x2c5be53", "vacant_insert_entry": "0x26dc590",
            "ordered_set_search": "inlined; indirect memcmp through GOT 0x64dfb50",
            "matched_706_byte_copy_insertion": "outlined call to 0x51d3200"}


def probe_observations(body, operands, variant):
    expected = 969 if variant == "direct" else 1003
    base.require(len(body) == expected, variant + " probe extent")
    symbols = {offset: symbol for offset, _, _, symbol, _ in operands}
    memcmp_offset = 0x297 if variant == "direct" else 0x29A
    base.require(symbols.get(memcmp_offset) == "memcmp", variant + " memcmp")
    insertion_offset = 0x35A if variant == "direct" else 0x37E
    insertion = symbols.get(insertion_offset, "")
    if variant == "direct":
        base.require("VacantEntry" in insertion and "insert_entry" in insertion, "direct vacant insertion")
        base.require(not any("9or_insert" in symbol for symbol in symbols.values()), "direct outlined or_insert")
        base.require(body[10:17] == bytes.fromhex("4881ecf8000000"), "direct stack reservation")
    else:
        base.require("Entry" in insertion and "9or_insert" in insertion, "helper outlined or_insert")
        base.require(not any("12insert_entry" in symbol for symbol in symbols.values()), "helper vacant insertion")
    return {"variant": variant, "bytes": len(body), "sha256": base.digest(body),
            "insertion_offset": insertion_offset, "insertion_symbol": insertion,
            "operand_symbols": [{"offset": offset, "kind": kind, "symbol": symbol}
                                for offset, kind, _, symbol, _ in operands]}


def build(name, helper=False):
    out = WORK / name
    if out.exists():
        shutil.rmtree(out)
    command = ["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
               "--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(out)]
    if helper:
        command += ["--features", "helper"]
    command += ["--", "-Csave-temps"]
    result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    log = "$ " + " ".join(command).replace(str(ROOT), "<ROOT>") + "\n" + result.stdout
    log = log.replace(str(ROOT), "<ROOT>") + "exit=" + str(result.returncode) + "\n"
    base.require(result.returncode == 0, "offline build: " + name)
    objects = [p.read_bytes() for p in (out / "release/deps").glob("settle_outcome-*.rcgu.o")]
    body, operands = base.function(objects, MARKER)
    return body, operands, log


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=TARGET)
    linked = image.blob[image.offset(START):image.offset(END)]
    target = target_observations(image, linked)
    direct_a, operands_a, log_a = build("direct-a")
    direct_b, operands_b, log_b = build("direct-b")
    base.require((direct_a, operands_a) == (direct_b, operands_b), "second direct build differs")
    helper, helper_operands, log_helper = build("helper", helper=True)
    direct = probe_observations(direct_a, operands_a, "direct")
    helper_row = probe_observations(helper, helper_operands, "helper")
    base.require(direct_a != linked and helper != linked, "unexpected identity claim")
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "result": "negative; no byte window",
             "target": target, "target_hex": linked.hex(), "probes": [direct, helper_row],
             "limitations": ["969-byte direct probe is five bytes shorter than target",
                             "1,003-byte helper probe outlines Entry::or_insert instead",
                             "neither probe is a relocation-qualified match"]}
    outputs = {"records.json": json.dumps(proof, indent=2) + "\n",
               "rebuilt.hex": (direct_a + helper).hex() + "\n", "offline.log": log_a + log_b + log_helper}
    for name, data in outputs.items():
        if args.save:
            (HERE / name).write_text(data)
        base.require((HERE / name).read_text() == data, "archive differs: " + name)
    print("target 974 bytes; direct 969; helper 1,003; no identity")
    print("two clean direct builds agree; target insertion and both probe shapes verified")


if __name__ == "__main__":
    main()
