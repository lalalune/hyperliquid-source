"""RE-010. Rebuild the validator-signed action vote and compare it with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/validator-action"
BASE = HERE.parent / "RE-010-node115-exchange-cleared-group/verify.py"
spec = importlib.util.spec_from_file_location("cleared_group", BASE)
group = importlib.util.module_from_spec(spec)
spec.loader.exec_module(group)
base = group.base
GOT, PC, PLT, MEMCPY = base.GOT, base.PC, base.PLT, group.MEMCPY
MARKER = "16validator_action17h"
VTABLE = (PC, -4, 0x64a7f68, None, "LazyLock closure vtable")
LOCATION = (PC, -4, 0x64a7f90, None, "LazyLock location")
COPY = (GOT, -4, MEMCPY, 7, "memcpy")
DROP = (PLT, -4, 0x5639630, None, "drop_in_place$LT$action..Action$GT$")
ONCE = (GOT, -4, 0x64df9f0, 0x5c87d50, "Once4call")
NESTED = (GOT, -4, 0x64df4c0, 0x1680cab, "panic_in_cleanup")
FIELDS = {
    0x33: (GOT, -4, 0x64dfff8, 0x64efc80, "MAINNET_PANEL"),
    0x3a: (GOT, -4, 0x64e0000, 0x64efcb0, "OTHER_PANEL"),
    0x9f: (PLT, -4, 0x149e4b0, None, "6search17h"),
    0xce: (GOT, -4, 0x64e6478, 0x36ca5b0, "validator_key"),
    0xfd: (PLT, -4, 0x5630000, None, "action..Error"),
    0x20f: (PLT, -4, 0x57c8f60, None, "4vote17h"),
    0x2c5: (PLT, -4, 0x53d6c50, None, "12with_cleared17h"),
    0x303: (PLT, -4, 0x53d6b30, None, "12with_cleared17h"),
    0x35f: (PC, -4, 0x64a7f50, None, "caller location"),
    0x36f: (PLT, -4, 0x5375fa0, None, "5clear17h"),
    0x381: (PLT, -4, 0x5247710, None, "4drop17h"),
    0x393: (PLT, -4, 0x565a210, None, "5clone17h"),
    # A second linked address for the symbol behind DROP.
    0x517: (PLT, -4, 0x53dbda0, None, "drop_in_place$LT$action..Action$GT$"),
    0x545: (PLT, -4, 0x63f0a50, None, "_Unwind_Resume"),
    **{at: COPY for at in (0x15d, 0x1ee, 0x26e, 0x2f9, 0x34c)},
    **{at: DROP for at in (0x3c3, 0x438, 0x52f, 0x53d)},
    **{at: VTABLE for at in (0x469, 0x4a9, 0x4e9)},
    **{at: LOCATION for at in (0x470, 0x4b0, 0x4f0)},
    **{at: ONCE for at in (0x485, 0x4c8, 0x505)},
    **{at: NESTED for at in (0x51f, 0x54b)},
}
# Start, the callee that applies the action, and the offset of the chain byte.
COPIES = {"wide": (0x54ccef0, 0x5397b50, 0x170a), "narrow": (0x54cd440, 0x538cd30, 0xb9a)}
for key, (start, callee, _) in COPIES.items():
    base.BODIES[key] = (start, start + 1359, MARKER,
                        FIELDS | {0x3aa: (PLT, -4, callee, None, "5apply17h")})


def build(name, *flags):
    """Compile the probe and return both instances, told apart by the chain byte."""
    out = WORK / name
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("action.*.rcgu.o"):
        old.unlink()
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
                    "--crate-name=action", "-Csave-temps", "--out-dir", out, *flags,
                    (HERE / "probe/main.rs").relative_to(ROOT)], check=True, cwd=ROOT)
    objects = [p.read_bytes() for p in sorted(out.glob("action.*.rcgu.o"))]
    names = {symbol for obj in objects for symbols, _, _ in base.object_functions(obj)
             for symbol in symbols if MARKER in symbol and not symbol.startswith(".")}
    base.require(len(names) == 2, "expected two instances")
    found = {}
    for symbol in sorted(names):
        body, operands = base.function(objects, symbol)
        (key,) = [k for k, (_, _, chain) in COPIES.items() if chain.to_bytes(4, "little") in body]
        found[key] = body, operands
    base.require(found.keys() == COPIES.keys(), "instances")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    index, name = group.imported(image, MEMCPY)
    base.require((index, name) == (7, "memcpy"), "import")
    relative = image.relative() | {MEMCPY: index}
    # The program is only compiled. `true` stands in for the linker.
    program = ("--crate-type=bin", "-Clinker=true")
    built = build("a", *program)
    base.require(built == build("b", *program), "second build differs")
    rows, data = [], b""
    for key, (start, _, _) in COPIES.items():
        end = base.BODIES[key][1]
        body, operands = built[key]
        base.require(image.exact_fde(start) == (start, end), "FDE")
        at = image.offset(start)
        linked = image.blob[at:at + end - start]
        bindings, masks, metrics = base.bind(key, body, operands, linked, image, relative)
        for row in bindings:
            if row["address"] == hex(MEMCPY):
                del row["slot_value"]
                row["slot_import"] = name
        counts = base.controls(key, body, operands, linked, image, relative)
        print(hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside operands,", counts)
        rows.append({"name": key, "start": start, "end": end, "source_offset": len(data),
                     "source_body_sha256": base.digest(body), "target_body_sha256": base.digest(linked),
                     "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                     "comparison": metrics, "corruptions_rejected": counts})
        data += body
    control = build("library", "--crate-type=rlib")
    library = {key: len(control[key][0]) for key in COPIES}
    base.require(1359 not in library.values(), "library control has the target extent")
    print("two builds agree, library control", library)
    proof = {"target_sha256": base.TARGET, "rustc": "1.95.0", "records": rows, "library_control": library}
    for name, text in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", data.hex())):
        if args.save:
            (HERE / name).write_text(text + "\n", encoding="utf-8")
        base.require((HERE / name).read_text(encoding="utf-8") == text + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
