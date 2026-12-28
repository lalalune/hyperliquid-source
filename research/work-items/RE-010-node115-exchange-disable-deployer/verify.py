#!/usr/bin/env python3
"""RE-010 #3919: Rebuild both copies of Exchange::disable_outcome_deployer (0x55dad50, 0x55db1d0, 2 x 1,150 B) and compare with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/disable-deployer"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
GOT, PC, PLT = base.GOT, base.PC, base.PLT
MARKER = "24disable_outcome_deployer17h"
MEMCMP = 0x64DFB50
COOLDOWN_SECS = struct.pack("<d", 183.0 * 86_400.0)
MSG_COOLDOWN = b"min staking duration not met"
MSG_ACTIVE = b"deployer has active outcomes"

COMMON = {
    0x055: (GOT, -4, 0x64E7E28, 0x420DE90, "lookup_deployer"),
    0x0A0: (PC, -4, 0x459A90, COOLDOWN_SECS[:4], "183d cooldown f64"),
    0x0A6: (GOT, -4, 0x64E0F70, 0x15ED960, "duration_from_secs_f64"),
    0x103: (GOT, -4, 0x64E0F78, 0x162A9A0, "NaiveTime22overflowing_add_signed"),
    0x17B: (GOT, -4, 0x64E0AA0, 0x16290D0, "NaiveDate8add_days"),
    0x230: (PC, -4, 0x4679D0, base.MAX[:4], "latest date"),
    0x237: (PC, 4, 0x4679D8, base.MAX[8:], "latest nanoseconds"),
    0x23E: (PC, 0, 0x4679D4, base.MAX[4:8], "latest second of day"),
    0x263: (PC, -4, 0x92A51D, MSG_COOLDOWN[:4], "min staking duration msg"),
    0x303: (PLT, -4, 0x3DDBAC0, None, "Callback$LT$C$GT$"),
    0x314: (PC, -4, 0x92A539, MSG_ACTIVE[:4], "deployer has active outcomes msg"),
    0x37F: (GOT, -4, MEMCMP, 12, "memcmp"),
    0x433: (PLT, -4, 0x4554AE0, None, "binary_search_by"),
}

COPIES = {
    "first": (0x55DAD50, 0x4E1C),
    "second": (0x55DB1D0, 0x42AC),
}

for key, (start, _) in COPIES.items():
    base.BODIES[key] = (start, start + 1150, MARKER, COMMON)


def verify_memcmp_import(image) -> int:
    matches = [(k, a, i) for s, k, a, i in image.relocations() if s == MEMCMP]
    base.require(len(matches) == 1, "expected unique memcmp GOT relocation")
    kind, addend, index = matches[0]
    base.require(kind == 6 and addend == 0, "expected GLOB_DAT relocation for memcmp")
    dynsym = image.named[".dynsym"]["offset"] + 24 * index
    st_name = struct.unpack_from("<I", image.blob, dynsym)[0]
    dynstr = image.named[".dynstr"]["offset"] + st_name
    end = image.blob.index(b"\x00", dynstr)
    name = image.blob[dynstr:end].decode("ascii")
    base.require((index, name) == (12, "memcmp"), f"unexpected import {(index, name)}")
    return index


def verify_full_constants(image) -> None:
    checks = [
        (0x459A90, COOLDOWN_SECS),
        (0x4679D0, base.MAX),
        (0x92A51D, MSG_COOLDOWN),
        (0x92A539, MSG_ACTIVE),
    ]
    for va, want in checks:
        at = image.offset(va)
        got = image.blob[at : at + len(want)]
        base.require(got == want, f"rodata mismatch at {hex(va)}")


def build(name: str, *flags: str):
    out = WORK / name
    for old in (out / "release/deps").glob("exchange_disable_deployer-*"):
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
    objects = [p.read_bytes() for p in sorted((out / "release/deps").glob("exchange_disable_deployer-*.rcgu.o"))]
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
    by_offset = {}
    for symbol in names:
        body, operands = base.function(objects, symbol)
        flag_off = struct.unpack_from("<I", body, 0x16)[0]
        by_offset[flag_off] = (body, operands)
    found = {}
    for key, (_, flag_off) in COPIES.items():
        base.require(flag_off in by_offset, f"missing flag_end offset {hex(flag_off)}")
        found[key] = by_offset[flag_off]
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    verify_full_constants(image)
    relative = dict(image.relative())
    relative[MEMCMP] = verify_memcmp_import(image)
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
            (HERE / name).write_text(text + "\n", encoding="utf-8")
        base.require((HERE / name).read_text(encoding="utf-8") == text + "\n", "archive differs: " + name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
