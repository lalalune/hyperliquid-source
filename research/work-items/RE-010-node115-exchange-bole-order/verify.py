"""RE-010. Rebuild the lending book's spot order and compare it with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/bole-order"
BASE = HERE.parent / "RE-010-node115-exchange-cleared-group/verify.py"
spec = importlib.util.spec_from_file_location("cleared_group", BASE)
group = importlib.util.module_from_spec(spec)
spec.loader.exec_module(group)
base = group.base
GOT, PC, PLT, MEMCPY = base.GOT, base.PC, base.PLT, group.MEMCPY
# Widest import into another codegen unit, in LLVM instructions (default 100).
LIMIT = "-Cllvm-args=-import-instr-limit=50"
# Constant operands: address and all bytes the instruction reads.
CONSTANTS = {
    0x178: (0x458dc8, struct.pack("<d", -1)),
    0x18d: (0x451210, struct.pack("<4I", 0x43300000, 0x45300000, 0, 0)),
    0x195: (0x450170, struct.pack("<2d", 2**52, 2**84)),
    0x1a9: (0x4592b0, struct.pack("<d", 1)),
    0x1e8: (0x459090, struct.pack("<d", 2**64)),
    0x1f6: (0x459090, struct.pack("<d", 2**64)),
    0x20a: (0x459360, struct.pack("<d", 2**63)),
    0x22c: (0x458d58, struct.pack("<d", 2**64 - 2048)),
    0x297: (0x4518f0, b"\xbb" * 16),
}
FIELDS = {
    0xdc: (PLT, -4, 0x35bf460, None, "11search_tree17h"),
    0x111: (PLT, -4, 0x4556410, None, "16binary_search_by17h"),
    0x1b3: (GOT, -4, 0x64e1890, 0x63efe40, "round"),
    0x343: (GOT, -4, 0x64e7f30, 0x449bd50, "11place_order17h"),
    0x38d: (GOT, -4, MEMCPY, 7, "memcpy"),
    0x3b3: (PC, -4, 0x64768d8, None, "token unwrap location"),
    0x3b9: (GOT, -4, 0x64df830, 0x1680c10, "unwrap_failed"),
    0x3c0: (PC, -4, 0x6476678, None, "spot index location"),
    0x3c9: (GOT, -4, 0x64df620, 0x1680cbf, "panic_bounds_check"),
    **{at: (PC, -4, dest, value[:4], "constant") for at, (dest, value) in CONSTANTS.items()},
}
# The two copies differ only in the address of the caller location.
COPIES = {"order": (0x2c80670, 0x644d9c0), "order-copy": (0x5a31270, 0x64b7ff8)}
for name, (start, location) in COPIES.items():
    base.BODIES[name] = (start, start + 973, "11order_token17h",
                         FIELDS | {0x31b: (PC, -4, location, None, "caller location")})


def build(name, *flags):
    out = WORK / name
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("order.*.rcgu.o"):
        old.unlink()
    common = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
              "-Adead_code", "--crate-type=rlib", "--out-dir", out]
    probe = (HERE / "probe").relative_to(ROOT)
    subprocess.run([*common, "--crate-name=node", probe / "node.rs"], check=True, cwd=ROOT)
    subprocess.run([*common, "--crate-name=order", "--extern", f"node={out / 'libnode.rlib'}",
                    "-Csave-temps", *flags, probe / "lib.rs"], check=True, cwd=ROOT)
    objects = [p.read_bytes() for p in sorted(out.glob("order.*.rcgu.o"))]
    return base.function(objects, "11order_token17h")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    index, name = group.imported(image, MEMCPY)
    base.require((index, name) == (7, "memcpy"), "import")
    relative = image.relative() | {MEMCPY: index}
    body, operands = build("a", LIMIT)
    base.require((body, operands) == build("b", LIMIT), "second build differs")
    local = {op[0]: op[4] for op in operands}
    for at, (dest, value) in CONSTANTS.items():
        where = image.offset(dest)
        base.require(image.blob[where:where + len(value)] == value, "target constant")
        base.require(local[at][:len(value)] == value, "source constant")
    rows = []
    for key in COPIES:
        start, end = base.BODIES[key][:2]
        base.require(image.exact_fde(start) == (start, end), "FDE")
        at = image.offset(start)
        linked = image.blob[at:at + end - start]
        bindings, masks, metrics = base.bind(key, body, operands, linked, image, relative)
        for row in bindings:
            if row["address"] == hex(MEMCPY):
                del row["slot_value"]
                row["slot_import"] = name
            elif row["offset"] in CONSTANTS:
                row["constant_hex"] = CONSTANTS[row["offset"]][1].hex()
        counts = base.controls(key, body, operands, linked, image, relative)
        print(hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside operands,", counts)
        rows.append({"name": key, "start": start, "end": end, "source_offset": 0,
                     "source_body_sha256": base.digest(body), "target_body_sha256": base.digest(linked),
                     "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                     "comparison": metrics, "corruptions_rejected": counts})
    wide, _ = build("wide")
    base.require(len(wide) != len(body), "default-limit control has the target extent")
    print("two builds agree, default import limit control", len(wide), "bytes")
    proof = {"target_sha256": base.TARGET, "rustc": "1.95.0", "flags": [LIMIT], "records": rows,
             "default_limit_control": {"size": len(wide), "sha256": base.digest(wide)}}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", body.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        base.require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
