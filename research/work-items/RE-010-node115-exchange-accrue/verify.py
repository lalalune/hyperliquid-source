"""RE-010. Rebuild the reserve interest update and compare it with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/accrue"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

DIVIDE = (base.GOT, -4, 0x64dfaf8, 0x63efec0, "__udivti3")
REPORT = (base.GOT, -4, 0x64e4ea8, 0x4524e40, "6report17h")
PLACE = (base.PC, -4, 0x6487460, None, "report location")
base.BODIES["accrue"] = (0x36a0200, 0x36a08ad, "6accrue17h", {
    **{at: DIVIDE for at in (0xab, 0x130, 0x163, 0x1be, 0x216, 0x25c, 0x2a8, 0x451,
                             0x497, 0x4c0, 0x507, 0x54d, 0x590)},
    **{at: PLACE for at in (0x5c8, 0x686)}, **{at: REPORT for at in (0x5d0, 0x691)}})


def build(name, *cfg):
    out = WORK / name
    subprocess.run(["cargo", "+1.95.0", "rustc", "--lib", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out,
                    "--", "--emit=obj", *cfg], check=True, cwd=ROOT, stderr=subprocess.DEVNULL)
    objects = [p.read_bytes() for p in (out / "release/deps").glob("accrue-*.o")]
    return base.function(objects, base.BODIES["accrue"][2])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    relative = image.relative()
    body, operands = build("a")
    base.require((body, operands) == build("b"), "second build differs")
    start, end = base.BODIES["accrue"][:2]
    base.require(image.exact_fde(start) == (start, end), "FDE")
    at = image.offset(start)
    linked = image.blob[at:at + end - start]
    bindings, masks, metrics = base.bind("accrue", body, operands, linked, image, relative)
    counts = base.controls("accrue", body, operands, linked, image, relative)
    shared, _ = build("shared", "--cfg", "shared")
    base.require(len(shared) != len(body), "shared control has the target extent")
    print(hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
          metrics["non_relocation_bytes"], "outside operands,", counts)
    print("two builds agree, shared-conversion control", len(shared), "bytes")
    row = {"name": "accrue", "start": start, "end": end, "source_offset": 0,
           "source_body_sha256": base.digest(body), "target_body_sha256": base.digest(linked),
           "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
           "comparison": metrics, "corruptions_rejected": counts}
    proof = {"target_sha256": base.TARGET, "rustc": "1.95.0", "records": [row],
             "shared_control": {"size": len(shared), "sha256": base.digest(shared)}}
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        base.require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
