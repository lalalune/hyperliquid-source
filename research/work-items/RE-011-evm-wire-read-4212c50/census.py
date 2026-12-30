"""RE-011 #3918. Static comparison of the MessagePack EvmBlockWire reader."""
import argparse
import importlib.util
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
BASE = ROOT / "research/work-items/RE-011-evm-tx-collect-1768fe0"
spec = importlib.util.spec_from_file_location("evm_collect", BASE / "census.py")
tx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tx)
check = tx.check
START = 0x4212C50


def build(out, source):
    rmp = out.parent / "rmp"
    manifest = BASE.parent / "RE-011-node115-bridge-identity-batch-13/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--jobs", "5",
                    "--manifest-path", manifest, "--target-dir", rmp, "-p", "rmp-serde"], check=True)
    args = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "--emit=obj",
            "-Copt-level=3", "-Coverflow-checks=y", "-Ccodegen-units=1"]
    for directory, crates in [(out, ("rethp", "hlevm", "once_cell")), (rmp, ("rmp_serde",))]:
        deps = directory / "release/deps"
        args += ["-L", "dependency=" + str(deps)]
        for crate in crates:
            lib, = deps.glob("lib" + crate + "-*.rlib")
            args += ["--extern", crate + "=" + str(lib)]
    with tempfile.TemporaryDirectory(dir=out.parent) as d:
        p = Path(d) / "read.rs"
        p.write_text(source, encoding="utf-8")
        subprocess.run(args + ["read.rs"], cwd=d, check=True)
        return p.with_suffix(".o").read_bytes()


def frame(elf, image):
    f = image.extent(START)
    check(f["lsda"] is None and f["end"] == 0x4212D5A, "target extent")
    pos, = [off-8 for off, kind, sec, add in tx.relocations(elf, ".eh_frame")
            if (kind, sec.name, add) == (2, ".text.read_block", 0)]
    raw = elf.get_section_by_name(".eh_frame").data()[pos:]
    raw = raw[:4 + int.from_bytes(raw[:4], "little")]
    target = image.read(f["fde"], 4 + int.from_bytes(image.read(f["fde"], 4), "little"))
    check(raw[12:17] == struct.pack("<IB", 266, 0), "range and augmentation")
    check(raw[12:] == target[12:] + bytes(4), "CFI and terminal DW_CFA_nop padding")
    return dict(extent=f, object_hex=raw.hex(), target_hex=target.hex())


def validate(image, binary):
    elf = tx.ELFFile(BytesIO(binary))
    obj = tx.q.object_function(binary, "read_block")
    result = tx.compare(image, START, obj)
    check(result["masked_bytes"] == 24 and result["data_literals_checked"] == 2, "operand count")
    check(set(sum(result["symbol_to_target"].values(), [])) == {
        "0x7c8b2e", "0x6483f78", "0x2f35020", "0x64e25a8", "0x64df508", "0x30461f0"}, "bindings")
    table, = [r for r in obj["relocations"] if r["object_symbol"].startswith(".data.rel.ro")]
    (off, kind, section, add), = tx.relocations(elf, table["object_symbol"])
    check((off, kind, add) == (0, 1, 0), "variant pointer relocation")
    check(bytes.fromhex(table["data"]) == struct.pack("<QQ", 0, 7), "variant slice")
    target = tx.ELFFile(BytesIO(image.data))
    dyn = target.get_section_by_name(".rela.dyn")
    slots = {off: (info, add) for off, info, add in struct.iter_unpack("<QQq", dyn.data())
             if off in (0x6483F78, 0x64E25A8, 0x64DF508)}
    check(slots[0x6483F78] == (8, 0x7C8B3A) and slots[0x64E25A8] == (8, 0x41D5D90), "relative slots")
    info, add = slots[0x64DF508]
    check(info & 0xffffffff == 6 and not add and
          target.get_section(dyn["sh_link"]).get_symbol(info >> 32).name == "memcpy", "memcpy")
    check(section.data() == image.read(0x7C8B3A, 7) == b"Reth115", "variant name")
    callers = tx.v.callers(image, START)
    check(callers == ["0x33b8a95", "0x33b96df"], "direct calls")
    row = dict(start=START, end=0x4212D5A, source_offset=0, source_body_sha256=result["built_sha256"],
               comparison=result, relocations=obj["relocations"], variant=section.data().hex(),
               slots={hex(k): v for k, v in slots.items()}, callers=callers, unwind=frame(elf, image))
    return dict(target_sha256=tx.v.TARGET_SHA, records=[row]), bytes.fromhex(obj["hex"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = tx.v.Image(tx.v.TARGET.read_bytes())
    print("RE-011 node #115", tx.v.TARGET_SHA)
    out = tx.build()
    source = (HERE / "read.rs").read_text(encoding="utf-8")
    result, body = validate(image, build(out, source))
    print(result["records"][0]["comparison"])
    print(result["records"][0]["unwind"])
    for old, new, expected in [("Reth115", "Reth116", "variant name"), ("#[cold]", "", "text differs")]:
        try:
            validate(image, build(out, source.replace(old, new)))
        except ValueError as e:
            check(str(e) == expected, str(e))
            print("reject", old, "->", repr(new), e)
        else:
            raise ValueError("control accepted")
    tx.controls(image, result["records"][0], body)
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, tx.sha(data))
