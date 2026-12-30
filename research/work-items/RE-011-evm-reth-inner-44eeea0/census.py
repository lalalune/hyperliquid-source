"""RE-011 #3918. Nested Reth115 block writer at ELF VA 0x44eeea0. MIT."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import subprocess
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKET = ROOT / "research/work-items/RE-011-evm-tx-collect-1768fe0"
sys.path.insert(0, str(PACKET))
import census as tx

check = tx.check
START = 0x44EEEA0
SIGNED = 0x44F18F0
HELPERS = dict(map=0x3D4F6D0, array=0x3D50270, key=0x41C6110, hash=0x3D3FA20,
               header=0x432ADB0, start=0x419A000, tx=0x41933B0, ommers=0x415AAA0,
               none=0x4199820, withdraw=0x41A66C0)


def compile_writer(out, dest, source, needle):
    args = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "--emit=obj",
            "-Copt-level=3", "-Coverflow-checks=y", "-Ccodegen-units=16", "-Clto=thin"]
    for directory, crates in [(out, ["rethp", "hlevm", "tikv_jemallocator"]),
                              (out.parent / "rmp", ["rmp", "rmp_serde"])]:
        deps = directory / "release/deps"
        args += ["-L", "dependency=" + str(deps)]
        for crate in crates:
            lib, = deps.glob("lib" + crate + "-*.rlib")
            args += ["--extern", crate + "=" + str(lib)]
    (dest / "wire.rs").write_text(source, encoding="utf-8")
    subprocess.run(args + ["wire.rs", "--out-dir", "."], cwd=dest, check=True)
    objects = [p.read_bytes() for p in sorted(dest.glob("wire.wire.*.o"))]
    literals = {}
    for blob in objects:
        literals.update(tx.q.data_symbols(blob))
    (data, obj), = [(blob, o) for blob in objects if (o := tx.q.object_function(blob, needle))]
    for r in obj["relocations"]:
        if r["kind"] == 2 and r["object_symbol"] in literals:
            r["data"] = literals[r["object_symbol"]].hex()
    return tx.ELFFile(BytesIO(data)), obj


def measure(image, elf, obj):
    c = tx.compare(image, START, obj)
    check(c["masked_bytes"] == 108 and c["data_literals_checked"] == 9, "fields")
    check([bytes.fromhex(b).decode() for _, b in c["data_literals"]] ==
          ["header", "hash", "header", "body", "BlockBodyWire", "transactions",
           "ommers", "withdrawals", "Withdrawals"], "keys")
    calls = {}
    for r in obj["relocations"]:
        check(r["width"] == 4 and r["addend"] == -4 and r["kind"] in (2, 4), "relocation")
        if r["kind"] == 4:
            symbol = r["object_symbol"]
            name, = [n for n in HELPERS if f"wire{len(n)}{n}17h" in symbol]
            check(c["symbol_to_target"][symbol] == [hex(HELPERS[name])], "call destination")
            site = START + r["offset"] - 1
            check(image.read(site, 1) == b"\xe8", "direct call")
            calls.setdefault(name, []).append(hex(site))
    check(calls.keys() == HELPERS.keys(), "callee set")
    f = image.extent(START)
    parent = json.loads((PACKET / "census.json").read_bytes())
    wrapper, = [r for r in parent["records"] if r["start"] == 0x4212B50]
    edge, = [r for r in wrapper["relocations"] if "inner" in r["object_symbol"]]
    site = wrapper["start"] + edge["offset"] - 1
    check(image.read(site, 1) == b"\xe8" and
          site + 5 + int.from_bytes(image.read(site+1, 4), "little", signed=True) == START, "wrapper")
    record = dict(start=START, end=f["end"], length=f["end"]-START, source_offset=0,
                  source_body_sha256=c["built_sha256"], symbol="inner", comparison=c,
                  relocations=obj["relocations"], unwind=tx.unwind(elf, "inner", image, f),
                  wrapper_call=hex(site), callers=tx.v.callers(image, START), calls=calls,
                  helpers={n: image.extent(a) for n, a in HELPERS.items()})
    return dict(target_sha256=tx.v.TARGET_SHA, records=[record]), bytes.fromhex(obj["hex"])


def signed_record(image, elf, obj):
    c = tx.q.compare(image, SIGNED, obj)
    check(not c["unmasked_unequal_offsets"] and c["masked_bytes"] == 112, "signed text")
    check(c["each_symbol_one_destination"] and c["distinct_symbols_distinct_destinations"], "bindings")
    check(c["data_literals_unequal"] == 1 and c["data_literals_checked"] == 8, "signed literals")
    expected = {k: HELPERS[k] for k in ("map", "array", "key")}
    expected.update(signature=0x3D42F10, legacy=0x44EC9F0, eip2930=0x44ED9B0,
                    eip1559=0x44ED300, eip4844=0x44EE450, eip7702=0x44EEB50)
    calls = {}
    for r in obj["relocations"]:
        check(r["width"] == 4 and r["addend"] == -4 and r["kind"] in (2, 4), "signed relocation")
        if r["kind"] == 4:
            symbol = r["object_symbol"]
            name, = [n for n in expected if f"wire{len(n)}{n}17h" in symbol]
            check(c["symbol_to_target"][symbol] == [hex(expected[name])], "signed edge")
            site = SIGNED + r["offset"] - 1
            check(image.read(site, 1) == b"\xe8", "signed call")
            calls.setdefault(name, []).append(hex(site))
    check(calls.keys() == expected.keys(), "signed callee set")
    base = 0x7D0240
    check(c["symbol_to_target"][".rodata.signed"] == [hex(base)], "signed table VA")
    raw = elf.get_section_by_name(".rodata.signed").data()
    target = image.read(base, 20)
    check(raw == bytes(20), "unplaced table")
    labels = []
    rels = list(tx.relocations(elf, ".rodata.signed"))
    check([r[0] for r in rels] == list(range(0, 20, 4)), "table length")
    for off, kind, section, addend in rels:
        label = SIGNED + addend - off
        check(kind == 2 and section.name == ".text.signed" and
              label == base + struct.unpack_from("<i", target, off)[0], "table entry")
        labels.append(hex(label))
    for site in (0x419346B, 0x41934B9, 0x41935DD):
        data = image.read(site, 5)
        check(data[0] == 0xe8 and site+5+struct.unpack_from("<i", data, 1)[0] == SIGNED, "collector")
    f = image.extent(SIGNED)
    body = bytes.fromhex(obj["hex"])
    return dict(start=SIGNED, end=f["end"], length=len(body), symbol="signed",
                source_body_sha256=tx.sha(body), comparison=c, relocations=obj["relocations"],
                unwind=tx.unwind(elf, "signed", image, f), callers=tx.v.callers(image, SIGNED), calls=calls,
                helpers={n: image.extent(a) for n, a in expected.items()},
                table=dict(address=hex(base), source=raw.hex(), target=target.hex(),
                           labels=labels, addends=[r[3] for r in rels])), body


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = tx.v.Image(tx.v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", tx.v.TARGET_SHA)
    out = tx.build()
    source = (HERE / "wire.rs").read_text(encoding="utf-8")
    manifest = PACKET.parent / "RE-011-node115-bridge-identity-batch-13/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j5",
                    "--manifest-path", manifest, "--target-dir", out.parent / "rmp",
                    "-p", "rmp", "-p", "rmp-serde"], check=True)

    def run(src, needle="inner"):
        with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
            return compile_writer(out, Path(tmp), src, needle)

    result, body = measure(image, *run(source))
    check(measure(image, *run(source)) == (result, body), "two builds")
    r, = result["records"]
    c = r["comparison"]
    print("Two builds", hex(START), c["raw_equal_bytes"], "/", len(body), "raw equal, masked",
          c["masked_bytes"], "unmasked differences", c["unmasked_unequal_offsets"])
    print("wrapper", r["wrapper_call"], "calls", r["calls"])
    print("literals", c["data_literals"])
    tx.controls(image, r, body)
    _, bad = run(source.replace('"withdrawals"', '"withdrawalz"'))
    diff = tx.q.compare(image, START, bad)
    check(not diff["unmasked_unequal_offsets"] and diff["data_literals_unequal"] == 1, "key control")
    print("reject withdrawal key corruption despite identical nonrelocated text")
    _, bad = run(source.replace("_flags: [u8; 3]", "_flags: [u8; 2]"))
    alt = tx.q.compare(image, START, bad)
    check(len(alt["unmasked_unequal_offsets"]) == 9, "flag location")
    print("reject named flag at +10", alt["unmasked_unequal_offsets"])
    signed, second = signed_record(image, *run(source, "signed"))
    check(signed_record(image, *run(source, "signed")) == (signed, second), "signed rebuild")
    print("Two builds", hex(SIGNED), signed["comparison"]["raw_equal_bytes"], "/", len(second),
          "raw equal, masked", signed["comparison"]["masked_bytes"], "unmasked differences []")
    print("signed table", signed["table"])
    print("signed calls", signed["calls"])
    _, wrong = run(source.replace('"Eip4844"', '"Eip4845"'), "signed")
    diff = tx.q.compare(image, SIGNED, wrong)
    check(not diff["unmasked_unequal_offsets"] and diff["data_literals_unequal"] == 2, "variant key")
    print("reject Eip4845 despite identical nonrelocated text")
    signed["source_offset"] = len(body)
    result["records"].append(signed)
    body += second
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, tx.sha(data))
