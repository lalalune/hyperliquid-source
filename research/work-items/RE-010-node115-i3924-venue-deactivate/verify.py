"""RE-010 #3924. Rebuild the outcome deployer deactivation 0x2c5f650 and compare it with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/action-dispatch115/venue-deactivate"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
GOT, PC, PLT, MAX = base.GOT, base.PC, base.PLT, base.MAX
STAKE = b"min staking duration not met"
ACTIVE = b"deployer has active outcomes"
TEXTS = {0x212: STAKE, 0x2c3: ACTIVE}
MEMCMP = 0x64dfb50
# Field offset: kind, addend, linked address, slot value or four constant bytes, source symbol or role.
base.BODIES["deactivate"] = (0x2c5f650, 0x2c5fa7e, "19deactivate_deployer17h", {
    0x55: (GOT, -4, 0x64e7e28, 0x420de90, "active_deployer_row"),
    0xb2: (GOT, -4, 0x64e0f78, 0x162a9a0, "NaiveTime22overflowing_add_signed"),
    0x12a: (GOT, -4, 0x64e0aa0, 0x16290d0, "NaiveDate8add_days"),
    0x1df: (PC, -4, 0x4679d0, MAX[:4], "latest date"),
    0x1e6: (PC, 4, 0x4679d8, MAX[8:], "latest nanoseconds"),
    0x1ed: (PC, 0, 0x4679d4, MAX[4:8], "latest second of day"),
    0x212: (PC, -4, 0x60e917, STAKE[:4], "min staking text"),
    0x2b2: (PLT, -4, 0x3ddbac0, None, "ProducerCallback"),
    0x2c3: (PC, -4, 0x60e933, ACTIVE[:4], "active outcomes text"),
    0x32e: (GOT, -4, MEMCMP, 12, "memcmp"),
    0x3e3: (PLT, -4, 0x4554ae0, None, "6search17h")})
KEYS = ("deactivate",)


def build(name):
    out = WORK / name
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out,
                    "--", "-Clinker=true", "-Csave-temps"],
                   check=True, cwd=ROOT, stderr=subprocess.DEVNULL)
    objects = [p.read_bytes() for p in (out / "release/deps").glob("venue_deactivate-*.rcgu.o")]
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
    parser.add_argument("--operands", action="store_true", help="print the rebuilt relocation operands")
    args = parser.parse_args()
    image = base.load_image(expected=base.TARGET)
    relative = image.relative()
    built = build("a")
    if args.operands:
        for op in built["deactivate"][1]:
            print(hex(op[0]), op[1], op[2], op[3][:90])
        return
    base.require(built == build("b"), "second build differs")
    for address, text in ((0x60e917, STAKE), (0x60e933, ACTIVE)):
        at = image.offset(address)
        base.require(image.blob[at:at + len(text)] == text, "target text")
    # The linker binds the memcmp slot by name; the checks use its symbol index.
    index, symbol = imported(image, MEMCMP)
    base.require(symbol == "memcmp", "imported name")
    relative = relative | {MEMCMP: index}
    rows, code = [], b""
    for key in KEYS:
        start, end = base.BODIES[key][:2]
        base.require(image.exact_fde(start) == (start, end), "FDE")
        at = image.offset(start)
        linked = image.blob[at:at + end - start]
        body, operands = built[key]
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
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        base.require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
