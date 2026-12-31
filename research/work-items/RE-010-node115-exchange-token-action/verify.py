"""RE-010. Rebuild the token action wrapper and compare it with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/token-action"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
GOT, PC, PLT = base.GOT, base.PC, base.PLT

base.BODIES["action"] = (0x2c6bbf0, 0x2c6bed9, "12token_action17h", {
    0x3e: (PLT, -4, 0x2c94f00, None, "drop_in_place"),
    0x83: (PLT, -4, 0x2a8a770, None, "4user17h"),
    0xcd: (PLT, -4, 0x239e390, None, "5check17h"),
    0x101: (PLT, -4, 0x2a88af0, None, "6before17h"),
    0x117: (PLT, -4, 0x2c3d2e0, None, "3act17h"),
    0x128: (PC, -4, 0x644d840, None, "call location"),
    0x140: (PLT, -4, 0x2a88380, None, "7after_e17h"),
    0x176: (PLT, -4, 0x2c3d2e0, None, "3act17h"),
    0x1df: (PLT, -4, 0x2a83ef0, None, "5after17h"),
    0x253: (PLT, -4, 0x2aae850, None, "3log17h"),
    0x2d7: (PLT, -4, 0x2c94f00, None, "drop_in_place"),
    0x2df: (PLT, -4, 0x63f0a50, None, "_Unwind_Resume"),
    0x2e5: (GOT, -4, 0x64df4c0, 0x1680cab, "panic_in_cleanup")})


def build(name):
    out = WORK / name
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out,
                    "--", "-Csave-temps"], check=True, cwd=ROOT, stderr=subprocess.DEVNULL)
    objects = [p.read_bytes() for p in (out / "release/deps").glob("token_action-*.rcgu.o")]
    return base.function(objects, base.BODIES["action"][2])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    relative = image.relative()
    body, operands = build("a")
    base.require((body, operands) == build("b"), "second build differs")
    start, end = base.BODIES["action"][:2]
    base.require(image.exact_fde(start) == (start, end), "FDE")
    at = image.offset(start)
    linked = image.blob[at:at + end - start]
    bindings, masks, metrics = base.bind("action", body, operands, linked, image, relative)
    counts = base.controls("action", body, operands, linked, image, relative)
    print(hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
          metrics["non_relocation_bytes"], "outside operands,", counts)
    row = {"name": "action", "start": start, "end": end, "source_offset": 0,
           "source_body_sha256": base.digest(body), "target_body_sha256": base.digest(linked),
           "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
           "comparison": metrics, "corruptions_rejected": counts}
    proof = {"target_sha256": base.TARGET, "rustc": "1.95.0", "records": [row]}
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        base.require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
