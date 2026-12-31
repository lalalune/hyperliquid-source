"""RE-010. Rebuild the target-utilization delta and compare it with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/target-delta"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

DIVIDE = (base.GOT, -4, 0x64dfaf8, 0x63efec0, "__udivti3")
base.BODIES["delta"] = (0x36a0fe0, 0x36a1327, "12target_delta17h", {
    at: DIVIDE for at in (0x4c, 0xd7, 0x154, 0x19e, 0x1fb, 0x272, 0x335)})


def build(name, *cfg):
    out = WORK / name
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
                    "-Ccodegen-units=1", "--crate-type=rlib", "--emit=obj", "-Adead_code",
                    "--check-cfg=cfg(inlined)", *cfg, (HERE / "layout.rs").relative_to(ROOT),
                    "--out-dir", out], check=True, cwd=ROOT)
    return base.function([(out / "layout.o").read_bytes()], base.BODIES["delta"][2])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    relative = image.relative()
    body, operands = build("a")
    base.require((body, operands) == build("b"), "second build differs")
    start, end = base.BODIES["delta"][:2]
    base.require(image.exact_fde(start) == (start, end), "FDE")
    at = image.offset(start)
    linked = image.blob[at:at + end - start]
    bindings, masks, metrics = base.bind("delta", body, operands, linked, image, relative)
    counts = base.controls("delta", body, operands, linked, image, relative)
    inlined, _ = build("inlined", "--cfg", "inlined")
    base.require(len(inlined) != len(body), "inlined control has the target extent")
    print(hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
          metrics["non_relocation_bytes"], "outside operands,", counts)
    print("two builds agree, inlined control", len(inlined), "bytes")
    row = {"name": "delta", "start": start, "end": end, "source_offset": 0,
           "source_body_sha256": base.digest(body), "target_body_sha256": base.digest(linked),
           "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
           "comparison": metrics, "corruptions_rejected": counts}
    proof = {"target_sha256": base.TARGET, "rustc": "1.95.0", "records": [row],
             "inlined_control": {"size": len(inlined), "sha256": base.digest(inlined)}}
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        base.require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
