"""RE-010. Rebuild the 10,000-height digest gate and compare it with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/snapshot-gate"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
GOT, PC, PLT = base.GOT, base.PC, base.PLT
KEY = "gate"
START, END = 0x5a6db30, 0x5a6dd2f
TEXT = b"assertion failed: freeze_height >= self.locus.context.height()"
base.BODIES[KEY] = (START, END, "Exchange7publish17h", {
    0x6e: (GOT, -4, 0x64df4a0, 0x635de30, "sdallocx"),
    0x87: (GOT, -4, 0x64df4a0, 0x635de30, "sdallocx"),
    0x11a: (PLT, -4, 0x581a4f0, None, "4push17h"),
    0x1cd: (GOT, -4, 0x64e02e8, 0x5c9b050, "process5abort"),
    0x1d4: (PC, -4, 0x929b14, TEXT[:4], "assertion text"),
    0x1db: (PC, -4, 0x64aa278, None, "exchange.rs:607:17"),
    0x1e6: (GOT, -4, 0x64df730, 0x1680e60, "core9panicking5panic"),
    0x1f3: (PLT, -4, 0x5a4f110, None, "Produced"),
    0x1fb: (PLT, -4, 0x63f0a50, None, "_Unwind_Resume")})


def build(name):
    out = WORK / name
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out,
                    "--", "-Csave-temps"], check=True, cwd=ROOT, stderr=subprocess.DEVNULL)
    objects = [p.read_bytes() for p in (out / "release/deps").glob("snapshot_gate-*.rcgu.o")]
    return base.function(objects, base.BODIES[KEY][2])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    relative = image.relative()
    base.require(image.exact_fde(START) == (START, END), "FDE")
    body, operands = build("a")
    base.require((body, operands) == build("b"), "second build differs")
    at = image.offset(START)
    linked = image.blob[at:at + END - START]
    bindings, masks, metrics = base.bind(KEY, body, operands, linked, image, relative)
    at = image.offset(0x929b14)
    base.require(image.blob[at:at + len(TEXT)] == TEXT, "assertion text")
    base.require(image.location(0x64aa278, relative) == ("l1/src/exchange/exchange.rs", 607, 17), "location")
    counts = base.controls(KEY, body, operands, linked, image, relative)
    print(hex(START), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
          metrics["non_relocation_bytes"], "outside operands,", counts)
    proof = {"target_sha256": base.TARGET, "rustc": "1.95.0", "records": [{
        "name": KEY, "start": START, "end": END, "source_offset": 0,
        "source_body_sha256": base.digest(body), "target_body_sha256": base.digest(linked),
        "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
        "comparison": metrics, "corruptions_rejected": counts}]}
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        base.require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
