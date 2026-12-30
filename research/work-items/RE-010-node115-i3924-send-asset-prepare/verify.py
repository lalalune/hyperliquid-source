"""RE-010 #3924. Rebuild the three AgentSendAsset preparation copies and compare them with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/action-dispatch115/send-asset-prepare"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402

GOT, PLT = base.GOT, base.PLT
MARKER = "18prepare_send_asset17h"
MEMCPY = 0x64df508


def fields():
    """Field offset: kind, addend, linked address, slot value, source symbol (same in all copies)."""
    return {
        0x3f: (GOT, -4, 0x64e0b88, 0x150d640, "13parse_address"),
        0xa0: (GOT, -4, 0x64e0b88, 0x150d640, "13parse_address"),
        0x155: (GOT, -4, 0x64e50f8, 0x46dbba0, "11token_index"),
        0x182: (GOT, -4, 0x64e7b78, 0x3c4a730, "6amount"),
        0x1ca: (GOT, -4, 0x64e5100, 0x446ad60, "3dex"),
        0x20b: (GOT, -4, 0x64e5100, 0x446ad60, "3dex"),
        0x2e4: (GOT, -4, 0x64df480, 0x6355830, "_rjem_malloc"),
        0x301: (GOT, -4, MEMCPY, None, "memcpy"),
        0x404: (GOT, -4, 0x64df498, 0x141e264, "handle_error"),
        0x428: (PLT, -4, 0x63f0a50, None, "_Unwind_Resume"),
        0x42e: (GOT, -4, 0x64df4c0, 0x1680cab, "panic_in_cleanup"),
    }


# role: start, end, build configuration
COPIES = {
    "central": (0x2c36330, 0x2c36762, ()),
    "timed": (0x557cfa0, 0x557d3d2, ()),
    "recording": (0x557d3e0, 0x557d812, ("--cfg", "recording")),
}


def build(name, cfg):
    out = WORK / name
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "--bin", "send_asset_prepare",
                    "--target-dir", out, "--", "-Clinker=true", "-Csave-temps", *cfg],
                   check=True, cwd=ROOT, stderr=subprocess.DEVNULL)
    paths = [p for p in (out / "release/deps").glob("send_asset_prepare-*.rcgu.o")
             if b"prepare_send_asset" in p.read_bytes()]
    base.require(len(paths) == 1, "one object defines the preparation")
    return base.function([paths[0].read_bytes()], MARKER), paths[0]


def imported(image, slot):
    """Symbol name bound to one GLOB_DAT slot."""
    (index,) = [sym for at, kind, _, sym in image.relocations() if at == slot and kind == 6]
    symbols, strings = image.named[".dynsym"], image.named[".dynstr"]
    name = struct.unpack_from("<I", image.blob, symbols["offset"] + 24 * index)[0]
    begin = strings["offset"] + name
    return index, bytes(image.blob[begin:image.blob.index(0, begin)]).decode()


def unwind_equal(obj, start):
    """FDE range, CFA program, CIE, personality, LSDA and type table, as in tools/unwind_compare_115.py."""
    target = unwind.load_target()
    have = unwind.Object(obj.read_bytes())
    hits = [r for r in have.functions() if any(MARKER in n for n in r[0])]
    base.require(len(hits) == 1, "one unwind record")
    _, shndx, offset, _ = hits[0]
    diff = unwind.differences(have.frame(shndx, offset), target.frame(start))
    base.require(not diff, "unwind differs: " + ",".join(diff))
    return list(unwind.FIELDS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    parser.add_argument("--operands", action="store_true", help="print the rebuilt relocation operands")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    index, symbol = imported(image, MEMCPY)
    base.require(symbol == "memcpy", "imported name")
    relative = image.relative() | {MEMCPY: index}
    builds = {}
    for flavour, cfg in (("plain", ()), ("recording", ("--cfg", "recording"))):
        first, obj = build(flavour + "-a", cfg)
        second, _ = build(flavour + "-b", cfg)
        base.require(first == second, "second build differs")
        builds[cfg] = (first, obj)
    if args.operands:
        for op in builds[()][0][1]:
            print(hex(op[0]), op[1], op[2], op[3][:90])
        return
    rows, code = [], b""
    for role, (start, end, cfg) in COPIES.items():
        (body, operands), obj = builds[cfg]
        table = {off: (k, a, d, (index if d == MEMCPY else v), r) for off, (k, a, d, v, r) in fields().items()}
        base.BODIES[role] = (start, end, MARKER, table)
        base.require(image.exact_fde(start) == (start, end), "FDE")
        at = image.offset(start)
        linked = image.blob[at:at + end - start]
        bindings, masks, metrics = base.bind(role, body, operands, linked, image, relative)
        counts = base.controls(role, body, operands, linked, image, relative)
        frames = unwind_equal(obj, start)
        rows.append({"name": role, "start": start, "end": end, "source_offset": len(code),
                     "source_body_sha256": base.digest(body), "target_body_sha256": base.digest(linked),
                     "build_cfg": list(cfg), "relocations": masks, "bindings": bindings,
                     "comparison": metrics, "unwind_equal": frames, "corruptions_rejected": counts})
        code += body
        print(hex(start), role, metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside operands, unwind equal,", counts)
    proof = {"target_sha256": base.TARGET, "rustc": "1.95.0", "records": rows}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", code.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n", encoding="utf-8")
        base.require((HERE / name).read_text(encoding="utf-8") == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
