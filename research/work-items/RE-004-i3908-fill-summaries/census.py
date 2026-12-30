#!/usr/bin/env python3
"""Compare the Rust rebuild of node #115 0x5a22c10 and 0x5a22910 with the node.

  --build DIR [--generate]  read both functions from the save-temps objects in DIR (replay.sh) and
                            check (or with --generate write) bodies.bin and windows.json
  --verify                  check the committed files against node #115 (default)

All bytes outside relocation fields must be equal, and every relocation field must refer to the
expected destination (FIELDS). bodies.bin holds the object code as compiled. MIT.
"""
import argparse
import importlib.util
import json
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("i3908_perp_price_text", HERE.parent / "RE-004-i3908-perp-price-text/census.py")
shared = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(shared)  # ELF and relocation readers of the sibling packet
Target, compare, sha = shared.Target, shared.compare, shared.sha
REL = HERE.relative_to(shared.ROOT).as_posix()

QTYS, PERP, SPOT = b"l1/src/qtys/mod.rs", b"l1/src/perp_meta.rs", b"l1/src/spot_meta.rs"
FIRST, SECOND = ("anon.", ("loc", QTYS, 831, 1)), ("anon.", ("loc", QTYS, 833, 1))
ALERT = ("quantity_alert", ("got", 0x4524E40))
UNWRAP, SUBTRACT = ("unwrap_failed", ("got", 0x1680C10)), ("panic_const_sub_overflow", ("got", 0x1681E40))


def powers():
    table = [1.0]
    while len(table) < 256:
        table.append(table[-1] * 10.0)
    return struct.pack("<256d", *table)


# u64 to f64 conversion constants, then the 256 powers of ten
FLOAT = [(".LCPI", ("bytes", struct.pack("<4I", 0x43300000, 0x45300000, 0, 0))),
         (".LCPI", ("bytes", struct.pack("<2d", 2.0**52, 2.0**84))), ("POW10", ("bytes", powers()))]

# symbol part, start, end, registered id, label, relocation fields in order
FUNCTIONS = [
    ("5fills4perp", 0x5A22C10, 0x5A22EF0, "node115-fp-i3908-p02v-5a22c10",
     "Perp fill summary: total size and average price of one order's fills as decimals (0x5a22c10)",
     [FIRST, ALERT, FIRST, SECOND, ALERT, FIRST, *FLOAT, ("anon.", ("loc", PERP, 163, 38)), UNWRAP,
      ("anon.", ("loc", PERP, 287, 28)), SUBTRACT]),
    ("5fills4spot", 0x5A22910, 0x5A22C0B, "node115-fp-i3908-p02v-5a22910",
     "Spot fill summary: total size and average price of one order's fills as decimals (0x5a22910)",
     [*FLOAT, FIRST, ALERT, FIRST, SECOND, ALERT, FIRST, ("anon.", ("loc", SPOT, 590, 25)),
      ("panic_bounds_check", ("got", 0x1680CBF)), ("anon.", ("loc", SPOT, 119, 33)), UNWRAP,
      ("anon.", ("loc", SPOT, 1055, 9)), SUBTRACT]),
]


def built(build):
    objects = [f for obj in sorted(Path(build).glob("*.rcgu.o")) for f in shared.parse_obj_funcs(obj)]
    out = []
    for part, *_ in FUNCTIONS:
        found = [f for f in objects if part in f["symbol"]]
        if len(found) != 1:
            raise ValueError(f"expected one {part} in {build}, found {len(found)}")
        for row in found[0]["relocations"]:
            # The ThinLTO promotion suffix depends on the build directory; drop it.
            row["symbol"] = re.sub(r"[.]llvm[.][0-9]+$", "", row["symbol"])
        out.append(found[0])
    return out


def check_fields(target, rows, which):
    """Each relocation field of the node must refer to what the rebuilt symbol stands for."""
    _, start, end, _, _, fields = FUNCTIONS[which]
    slots, body = target.relative(), target.body(start, end)
    if len(rows) != len(fields):
        raise ValueError(f"{len(rows)} relocation fields, expected {len(fields)}")
    for row, (part, want) in zip(rows, fields):
        at = row["offset"]
        dest = start + at + struct.unpack_from("<i", body, at)[0] - row["addend"]
        ok = part in row["symbol"]
        if want[0] == "got":
            ok &= slots.get(dest) == want[1] and want[1] in target.ends
        elif want[0] == "bytes":
            ok &= target.read(dest, len(want[1])) == (".rodata", want[1])
        else:
            size, line, column = struct.unpack("<QII", target.read(dest + 8, 16)[1])
            ok &= dest in slots and (target.read(slots[dest], size)[1], line, column) == want[1:]
        if not ok:
            raise ValueError(f"field +{at:#x} {row['symbol']} -> {dest:#x}, expected {part}")


def check(target, body, rows, which):
    _, start, end, *_ = FUNCTIONS[which]
    if target.ends.get(start) != end:
        raise ValueError("FDE extent differs")
    result = compare(body, target.body(start, end), rows)
    if not result["relocation_qualified"]:
        raise ValueError(f"differences outside relocations at {result['non_relocation_difference_offsets']}")
    check_fields(target, rows, which)
    return result


def documents(target, funcs):
    windows, equal, offset = [], [], 0
    for which, ((_, start, end, name, label, _), func) in enumerate(zip(FUNCTIONS, funcs)):
        equal.append(check(target, func["body"], func["relocations"], which)["raw_equal_bytes"])
        windows.append(dict(
            id=name, label=label, component="assets", target="node115", start=start, end=end,
            target_body_sha256=sha(target.body(start, end)),
            source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=offset, length=len(func["body"]),
                        body_sha256=sha(func["body"])),
            source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .eh_frame FDE vs whole STT_FUNC of the rebuild (rustc 1.95.0, thin LTO), equal lengths",
            evidence=f"{REL}/windows.json",
            relocations=dict(path=f"{REL}/windows.json", pointer=["relocations", which])))
        offset += len(func["body"])
    return dict(schema_version=1, work_item=HERE.name, target_sha256=shared.TARGET_SHA256,
                bodies_sha256=sha(b"".join(f["body"] for f in funcs)), windows=windows,
                relocations=[f["relocations"] for f in funcs], raw_equal_bytes=equal)


def verify(target=None, bodies=None):
    target = target or Target()
    doc = json.loads((HERE / "windows.json").read_text(encoding="utf-8"))
    bodies = (HERE / "bodies.bin").read_bytes() if bodies is None else bodies
    if sha(bodies) != doc["bodies_sha256"]:
        raise ValueError("bodies.bin digest mismatch")
    parts = [dict(body=bodies[w["source"]["offset"]:w["source"]["offset"] + w["source"]["length"]], relocations=r)
             for w, r in zip(doc["windows"], doc["relocations"], strict=True)]
    if documents(target, parts) != doc or len(parts) != len(FUNCTIONS):
        raise ValueError("windows.json differs")
    return [check(target, p["body"], p["relocations"], i) for i, p in enumerate(parts)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    target = Target()
    if args.build:
        funcs = built(args.build)
        bodies = b"".join(f["body"] for f in funcs)
        text = json.dumps(documents(target, funcs), indent=1) + "\n"
        if args.generate:
            (HERE / "bodies.bin").write_bytes(bodies)
            (HERE / "windows.json").write_text(text, encoding="utf-8")
        if (HERE / "bodies.bin").read_bytes() != bodies or (HERE / "windows.json").read_text(encoding="utf-8") != text:
            raise ValueError("build differs from the committed bodies.bin / windows.json")
        print("build reproduces bodies.bin", sha(bodies))
    for (_, start, _, _, _, names), r in zip(FUNCTIONS, verify(target)):
        print(f"{start:#x} {r['bytes']} B equal outside relocations, raw-equal {r['raw_equal_bytes']}, "
              f"{len(names)} relocation fields bound")


if __name__ == "__main__":
    main()
