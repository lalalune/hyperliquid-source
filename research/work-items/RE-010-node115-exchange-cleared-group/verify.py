"""RE-010. Rebuild the cleared-group vote and compare it with node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/cleared-group"
BASE = HERE.parent / "RE-010-node115-exchange-three-bodies/verify.py"
spec = importlib.util.spec_from_file_location("three_bodies", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
GOT, PC, PLT = base.GOT, base.PC, base.PLT
KEY = "cleared"
MEMCPY = 0x64df508
START, END = 0x2420c90, 0x2420e59
base.BODIES[KEY] = (START, END, "12vote_cleared17h", {
    0x1b: (GOT, -4, 0x64dfff8, 0x64efc80, "CHAIN_THREE"),
    0x48: (PLT, -4, 0x2463400, None, "clone_subtree"),
    0x51: (GOT, -4, 0x64e0000, 0x64efcb0, "OTHER_CHAINS"),
    0x7e: (PLT, -4, 0x2463400, None, "clone_subtree"),
    0xc5: (GOT, -4, MEMCPY, 7, "memcpy"),
    0x108: (PLT, -4, 0x2699750, None, "4vote17h"),
    0x112: (PLT, -4, 0x24726c0, None, "drop_in_place"),
    0x129: (PC, -4, 0x64304c0, None, "BTreeMap clone unwrap location"),
    0x12f: (GOT, -4, 0x64df830, 0x1680c10, "unwrap_failed"),
    0x14b: (PC, -4, 0x642fa80, None, "LazyLock closure vtable"),
    0x152: (PC, -4, 0x642faa8, None, "LazyLock location"),
    0x162: (GOT, -4, 0x64df9f0, 0x5c87d50, "Once4call"),
    0x181: (PC, -4, 0x642fa80, None, "LazyLock closure vtable"),
    0x188: (PC, -4, 0x642faa8, None, "LazyLock location"),
    0x198: (GOT, -4, 0x64df9f0, 0x5c87d50, "Once4call"),
    0x1aa: (PLT, -4, 0x24726c0, None, "drop_in_place"),
    0x1b7: (PLT, -4, 0x24385a0, None, "Action"),
    0x1bf: (PLT, -4, 0x63f0a50, None, "_Unwind_Resume"),
    0x1c5: (GOT, -4, 0x64df4c0, 0x1680cab, "panic_in_cleanup")})


def build(name):
    out = WORK / name
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out,
                    "--", "-Csave-temps"], check=True, cwd=ROOT, stderr=subprocess.DEVNULL)
    objects = [p.read_bytes() for p in (out / "release/deps").glob("cleared_group-*.rcgu.o")]
    return base.function(objects, base.BODIES[KEY][2])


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
    index, name = imported(image, MEMCPY)
    base.require((index, name) == (7, "memcpy"), "import")
    relative = image.relative() | {MEMCPY: index}
    base.require(image.exact_fde(START) == (START, END), "FDE")
    body, operands = build("a")
    base.require((body, operands) == build("b"), "second build differs")
    at = image.offset(START)
    linked = image.blob[at:at + END - START]
    bindings, masks, metrics = base.bind(KEY, body, operands, linked, image, relative)
    for row in bindings:
        if row["address"] == hex(MEMCPY):
            del row["slot_value"]
            row["slot_import"] = name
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
