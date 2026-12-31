"""RE-010. Rebuild the question outcome step and compare it with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/question-outcome"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
GOT, PC, PLT = base.GOT, base.PC, base.PLT
MARKER = "16question_outcome17h"
FREE = (GOT, -4, 0x64df4a0, 0x635de30, "sdallocx")
NEXT = (PLT, -4, 0x51e8020, None, "dying_next")
IDS = (PLT, -4, 0x5242f10, None, "4drop17h")
NESTED = (GOT, -4, 0x64df4c0, 0x1680cab, "panic_in_cleanup")
FIELDS = {
    0x38: (GOT, -4, 0x64e7ab0, 0x3c09590, "check"),
    0x67: (GOT, -4, 0x64e7ab8, 0x3bf4430, "take_holders"),
    0x20e: (GOT, -4, 0x64e7ac0, 0x3c093d0, "add_outcome"),
    0x664: (PLT, -4, 0x5b6ddf0, None, "6append17h"),
    0x780: (PC, -4, 0x64aa4e8, None, "caller location"),
    0x78b: (GOT, -4, 0x64e4ea8, 0x4524e40, "report"),
    0x7b6: (PLT, -4, 0x56265a0, None, "Event$GT$$GT$17h"),
    0x7e6: (PLT, -4, 0x56225a0, None, "Holders$GT$17h"),
    0x7ff: (PLT, -4, 0x5623aa0, None, "HoldersIter$GT$17h"),
    0x80c: (PLT, -4, 0x563d7b0, None, "Question$GT$17h"),
    0x814: (PLT, -4, 0x63f0a50, None, "_Unwind_Resume"),
    **{at: FREE for at in (0x33f, 0x4dc, 0x511, 0x6df, 0x701)},
    **{at: NEXT for at in (0x40c, 0x537, 0x6b7, 0x757)},
    **{at: IDS for at in (0x70e, 0x71b, 0x7ce)},
    **{at: NESTED for at in (0x7be, 0x7d6, 0x81a)},
}
# Start, then the two callees in which the copies differ.
COPIES = {"first": (0x5554660, 0x5554170, 0x593be40), "second": (0x5554e80, 0x5553c80, 0x593cad0)}
for key, (start, settle, publish) in COPIES.items():
    base.BODIES[key] = (start, start + 2078, MARKER, FIELDS | {
        0x4a6: (PLT, -4, settle, None, "6settle17h"), 0x68b: (PLT, -4, publish, None, "7publish17h")})


def build(name, *flags):
    """Compile the probe and return its two instances, which have their own callees."""
    out = WORK / name
    for old in (out / "release/deps").glob("question_outcome-*"):
        old.unlink()
    # The program is only compiled. `true` stands in for the linker.
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out,
                    "--", "-Csave-temps", "-Clinker=true", *flags],
                   check=True, cwd=ROOT, stderr=subprocess.DEVNULL)
    objects = [p.read_bytes() for p in sorted((out / "release/deps").glob("question_outcome-*.rcgu.o"))]
    names = sorted({symbol for obj in objects for symbols, _, _ in base.object_functions(obj)
                    for symbol in symbols if MARKER in symbol and not symbol.startswith(".")})
    base.require(len(names) == 2, "expected two instances")
    found = dict(zip(COPIES, (base.function(objects, symbol) for symbol in names)))
    for at in (0x4a6, 0x68b):
        callees = [op[3] for _, operands in found.values() for op in operands if op[0] == at]
        base.require(len(callees) == len(set(callees)), "shared callee")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    relative = image.relative()
    built = build("a")
    base.require(built == build("b"), "second build differs")
    rows, data = [], b""
    for key, (start, _, _) in COPIES.items():
        end = base.BODIES[key][1]
        body, operands = built[key]
        base.require(image.exact_fde(start) == (start, end), "FDE")
        at = image.offset(start)
        linked = image.blob[at:at + end - start]
        bindings, masks, metrics = base.bind(key, body, operands, linked, image, relative)
        counts = base.controls(key, body, operands, linked, image, relative)
        print(hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside operands,", counts)
        rows.append({"name": key, "start": start, "end": end, "source_offset": len(data),
                     "source_body_sha256": base.digest(body), "target_body_sha256": base.digest(linked),
                     "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                     "comparison": metrics, "corruptions_rejected": counts})
        data += body
    control = build("one-unit", "-Ccodegen-units=1")
    single = {key: len(control[key][0]) for key in COPIES}
    base.require(2078 not in single.values(), "one-unit control has the target extent")
    print("two builds agree, one-unit control", single)
    proof = {"target_sha256": base.TARGET, "rustc": "1.95.0", "records": rows, "one_unit_control": single}
    for name, text in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", data.hex())):
        if args.save:
            (HERE / name).write_text(text + "\n")
        base.require((HERE / name).read_text() == text + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
