#!/usr/bin/env python3
"""RE-010 #3919: Rebuild both copies of Exchange::register_question (0x55d6ab0, 0x55d6d60, 2 x 673 B) and compare with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/register-question"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
GOT, PLT = base.GOT, base.PLT
MARKER = "17register_question17h"

COMMON = {
    0x58: (GOT, -4, 0x64E7DF8, 0x3C08A60, "validate_register_question"),
    0x18A: (GOT, -4, 0x64E7E00, 0x3C07BA0, "apply_register_question"),
    0x245: (PLT, -4, 0x5B6DDF0, None, "append_event"),
    0x28F: (PLT, -4, 0x56265A0, None, "StoredEvent$GT$$GT$17h"),
    0x297: (PLT, -4, 0x63F0A50, None, "_Unwind_Resume"),
    0x29D: (GOT, -4, 0x64DF4C0, 0x1680CAB, "panic_in_cleanup"),
}

COPIES = {
    "first": (0x55D6AB0, 0x593CAD0),
    "second": (0x55D6D60, 0x593BE40),
}

for key, (start, publish_va) in COPIES.items():
    base.BODIES[key] = (
        start,
        start + 673,
        MARKER,
        COMMON | {0x26E: (PLT, -4, publish_va, None, "publish_vec")},
    )


def build(name: str, *flags: str):
    out = WORK / name
    for old in (out / "release/deps").glob("exchange_register_question-*"):
        old.unlink()
    subprocess.run(
        [
            "cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
            "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out,
            "--", "-Csave-temps", "-Clinker=true", *flags,
        ],
        check=True,
        cwd=ROOT,
        stderr=subprocess.DEVNULL,
    )
    objects = [p.read_bytes() for p in sorted((out / "release/deps").glob("exchange_register_question-*.rcgu.o"))]
    names = sorted(
        {
            symbol
            for obj in objects
            for symbols, _, _ in base.object_functions(obj)
            for symbol in symbols
            if MARKER in symbol and not symbol.startswith(".")
        }
    )
    base.require(len(names) == 2, f"expected two instances, got {len(names)}: {names}")
    found = dict(zip(COPIES, (base.function(objects, symbol) for symbol in names)))
    callees = [op[3] for _, operands in found.values() for op in operands if op[0] == 0x26E]
    base.require(len(callees) == len(set(callees)), "shared publish_vec callee")
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    relative = dict(image.relative())
    built = build("a")
    base.require(built == build("b"), "second build differs")
    rows, data = [], b""
    for key, (start, _) in COPIES.items():
        end = base.BODIES[key][1]
        body, operands = built[key]
        base.require(image.exact_fde(start) == (start, end), "FDE extent mismatch")
        at = image.offset(start)
        linked = image.blob[at : at + end - start]
        bindings, masks, metrics = base.bind(key, body, operands, linked, image, relative)
        counts = base.controls(key, body, operands, linked, image, relative)
        print(
            hex(start),
            metrics["bytes"],
            "bytes,",
            metrics["equal_non_relocation_bytes"],
            "/",
            metrics["non_relocation_bytes"],
            "outside operands,",
            counts,
        )
        rows.append(
            {
                "name": key,
                "start": start,
                "end": end,
                "source_offset": len(data),
                "source_body_sha256": base.digest(body),
                "target_body_sha256": base.digest(linked),
                "target_hex": linked.hex(),
                "relocations": masks,
                "bindings": bindings,
                "comparison": metrics,
                "corruptions_rejected": counts,
            }
        )
        data += body
    proof = {"target_sha256": base.TARGET, "rustc": "1.95.0", "records": rows}
    for name, text in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", data.hex())):
        if args.save:
            (HERE / name).write_text(text + "\n")
        base.require((HERE / name).read_text() == text + "\n", "archive differs: " + name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
