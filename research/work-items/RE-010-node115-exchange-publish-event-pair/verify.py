#!/usr/bin/env python3
"""RE-010 #3919: Rebuild both copies of publish_event_pair (0x55dea90, 0x55deb20, 2 x 143 B) and compare with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/publish-event-pair"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
GOT, PLT = base.GOT, base.PLT
MARKER = "18publish_event_pair17h"
MEMCPY = 0x64DF508

COMMON = {
    0x37: (GOT, -4, MEMCPY, 7, "memcpy"),
    0x44: (PLT, -4, 0x5B6D600, None, "push_pair"),
    0x7D: (PLT, -4, 0x56265A0, None, "EventItem$GT$$GT$17h"),
    0x85: (PLT, -4, 0x63F0A50, None, "_Unwind_Resume"),
    0x8B: (GOT, -4, 0x64DF4C0, 0x1680CAB, "panic_in_cleanup"),
}

COPIES = {
    "first": (0x55DEA90, 0x593CAD0),
    "second": (0x55DEB20, 0x593BE40),
}

for key, (start, publish_va) in COPIES.items():
    base.BODIES[key] = (
        start,
        start + 143,
        MARKER,
        COMMON | {0x65: (PLT, -4, publish_va, None, "publish_vec")},
    )


def verify_memcpy_import(image) -> int:
    matches = [(k, a, i) for s, k, a, i in image.relocations() if s == MEMCPY]
    base.require(len(matches) == 1, "expected unique memcpy GOT relocation")
    kind, addend, index = matches[0]
    base.require(kind == 6 and addend == 0, "expected GLOB_DAT relocation for memcpy")
    dynsym = image.named[".dynsym"]["offset"] + 24 * index
    st_name = struct.unpack_from("<I", image.blob, dynsym)[0]
    dynstr = image.named[".dynstr"]["offset"] + st_name
    end = image.blob.index(b"\x00", dynstr)
    name = image.blob[dynstr:end].decode("ascii")
    base.require((index, name) == (7, "memcpy"), f"unexpected import {(index, name)}")
    return index


def build(name: str, *flags: str):
    out = WORK / name
    for old in (out / "release/deps").glob("exchange_publish_event_pair-*"):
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
    objects = [p.read_bytes() for p in sorted((out / "release/deps").glob("exchange_publish_event_pair-*.rcgu.o"))]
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
    callees = [op[3] for _, operands in found.values() for op in operands if op[0] == 0x65]
    base.require(len(callees) == len(set(callees)), "shared publish_vec callee")
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    relative = dict(image.relative())
    relative[MEMCPY] = verify_memcpy_import(image)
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
    for name, text in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", data.hex())):
        if args.save:
            (HERE / name).write_text(text + "\n")
        base.require((HERE / name).read_text() == text + "\n", "archive differs: " + name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
