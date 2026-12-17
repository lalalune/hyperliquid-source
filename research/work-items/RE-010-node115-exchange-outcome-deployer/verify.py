"""RE-010. Rebuild the active outcome deployer check and compare it with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/outcome-deployer"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
GOT, PC, PLT = base.GOT, base.PC, base.PLT
MISSING = b"not an outcome deployer"
INACTIVE = b"not an active outcome deployer"
TEXTS = {0x182: MISSING, 0x1ad: INACTIVE, 0x1f0: MISSING}
MEMCMP = 0x64dfb50
base.BODIES["check"] = (0x420e470, 0x420e75d, "22check_outcome_deployer17h", {
    0x70: (GOT, -4, MEMCMP, 12, "memcmp"),
    0x140: (PLT, -4, 0x4554ae0, None, "6search17h"),
    0x182: (PC, -4, 0x7c8a97, MISSING[:4], "missing text"),
    0x1a1: (PLT, -4, 0x42320d0, None, "drop_in_place"),
    0x1ad: (PC, -4, 0x7c8aae, INACTIVE[:4], "inactive text"),
    0x1ce: (PLT, -4, 0x42320d0, None, "drop_in_place"),
    0x1f0: (PC, -4, 0x7c8a97, MISSING[:4], "missing text")})
KEYS = ("check",)


def build(name):
    out = WORK / name
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out,
                    "--", "-Csave-temps"], check=True, cwd=ROOT, stderr=subprocess.DEVNULL)
    objects = [p.read_bytes() for p in (out / "release/deps").glob("outcome_deployer-*.rcgu.o")]
    return {key: base.function(objects, base.BODIES[key][2]) for key in KEYS}


def imported(image, slot):
    """Symbol index and name bound to one GLOB_DAT slot."""
    (index,) = [sym for at, kind, _, sym in image.relocations() if at == slot and kind == 6]
    symbols, strings = image.named[".dynsym"], image.named[".dynstr"]
    name = struct.unpack_from("<I", image.blob, symbols["offset"] + 24 * index)[0]
    begin = strings["offset"] + name
    return index, bytes(image.blob[begin:image.blob.index(0, begin)]).decode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    relative = image.relative()
    at = image.offset(0x7c8a97)
    base.require(image.blob[at:at + len(MISSING + INACTIVE)] == MISSING + INACTIVE, "target text")
    # The linker binds this slot by name; the checks use its symbol index.
    index, symbol = imported(image, MEMCMP)
    base.require(symbol == "memcmp", "imported name")
    relative = relative | {MEMCMP: index}
    built = build("a")
    base.require(built == build("b"), "second build differs")
    rows, code = [], b""
    for key in KEYS:
        start, end = base.BODIES[key][:2]
        base.require(image.exact_fde(start) == (start, end), "FDE")
        at = image.offset(start)
        linked = image.blob[at:at + end - start]
        body, operands = built[key]
        # The shared check reads four bytes of a constant; the texts are longer.
        data = {op[0]: op[4] for op in operands}
        for offset, text in TEXTS.items():
            base.require(data[offset][:len(text)] == text, "source text")
        bindings, masks, metrics = base.bind(key, body, operands, linked, image, relative)
        counts = base.controls(key, body, operands, linked, image, relative)
        rows.append({"name": key, "start": start, "end": end, "source_offset": len(code),
                     "source_body_sha256": base.digest(body), "target_body_sha256": base.digest(linked),
                     "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                     "comparison": metrics, "corruptions_rejected": counts})
        code += body
        print(hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside operands,", counts)
    proof = {"target_sha256": base.TARGET, "rustc": "1.95.0", "records": rows}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", code.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        base.require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
