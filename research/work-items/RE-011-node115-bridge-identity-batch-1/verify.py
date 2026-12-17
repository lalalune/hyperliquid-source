"""Rebuild the node #115 withdrawal wrapper twice. Never run either ELF."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x44D83F0, 0x44D8583
FLAGS = ["--edition=2021", "--crate-type=rlib", "-C", "relocation-model=pie",
         "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "codegen-units=1",
         "--emit=obj"]
DESTINATIONS = [
    0x3689150, 0x64f01d8, 0x7d3212, 0x648c5f8, 0x648c418, 0x64df6a0,
    0x7d30e2, 0x648c430, 0x64df770, 0x64f01c0, 0x64f01d8, 0x63fe250,
    0x63fe278, 0x64df9f0, 0x44e0810, 0x63f0a50, 0x64df4c0,
]
SLOTS = {
    0x64e7ba8: START, 0x648c5f8: 0x44e0810, 0x64f01c0: 0x1568de0,
    0x64df6a0: 0x1680c30, 0x64df770: 0x1680bd0, 0x64df9f0: 0x5c87d50,
    0x64df4c0: 0x1680cab, 0x648c418: 0x43e33a, 0x648c430: 0x43e33a,
}
# The probe's legacy symbol hashes and its anonymous-constant names follow
# crate hashes that cargo derives from the absolute checkout path, so they
# differ between clones even though bytes and relocations agree.
BUILD_HASHES = [(re.compile(r"17h[0-9a-f]{16}E"), "17h<hash>E"),
                (re.compile(r"\.Lanon\.[0-9a-f]{32}\."), ".Lanon.<hash>.")]


def section(data, name):
    s, = [s for s in sections(data) if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)

    def read(name, va, length):
        s, = [s for s in secs if s["name"] == name]
        off = va - s["address"]
        require(0 <= off <= s["size"] - length, name)
        pos = off + s["offset"]
        return data[pos:pos + length]

    fde, = [f for f in eh_frame_records(data, secs)[1] if f["start"] == START]
    require(fde["end"] == END, "FDE changed")
    rels = {va: val for va, kind, val in struct.iter_unpack("<QQq", section(data, ".rela.dyn"))
            if kind == 8}
    require(all(rels[k] == v for k, v in SLOTS.items()), "slot mismatch")
    call = read(".text", 0x2c3f2c6, 6)
    require(call[:2] == b"\xff\x15" and
            0x2c3f2cc + struct.unpack_from("<i", call, 2)[0] == 0x64e7ba8, "caller")
    require(read(".rodata", 0x43e33a, 17) == b"l1/src/bridge2.rs", "path")
    for va, line, col in [(0x648c418, 145, 95), (0x648c430, 147, 68)]:
        require(read(".data.rel.ro", va + 8, 16) == struct.pack("<QII", 17, line, col), "location")
    require(read(".data.rel.ro", 0x648c600, 16) == struct.pack("<QQ", 112, 16), "error layout")
    return read(".text", START, END - START), fde


def build(path, captured):
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", "src/bridge/Cargo.toml", "--target-dir", path],
                   cwd=ROOT, check=True)
    lib = path / "release"
    obj = path / "probe.o"
    subprocess.run(["rustc", "+1.95.0", *FLAGS, "--extern", f"bridge={lib}/libbridge.rlib",
                    "-L", f"dependency={lib}/deps", str((HERE / "probe.rs").relative_to(ROOT)),
                    "-o", obj], cwd=ROOT, check=True)
    data = obj.read_bytes()
    body = section(data, ".text.withdraw")
    symtab = section(data, ".symtab")
    names = section(data, ".strtab")
    secs = sections(data)
    rows = []
    for off, info, add in struct.iter_unpack("<QQq", section(data, ".rela.text.withdraw")):
        name, _, _, idx = struct.unpack_from("<IBBH", symtab, 24 * (info >> 32))
        symbol = names[name:names.index(0, name)].decode() if name else secs[idx]["name"]
        dest = START + off + 4 + struct.unpack_from("<i", captured, off)[0]
        if symbol.startswith(".rodata."):
            literal = section(data, symbol)
            require(literal in (b"called `Result::unwrap()` on an `Err` value",
                                b"bridge2 withdrawal balance bug"), "diagnostic")
            image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
            require(image[dest:dest + len(literal)] == literal, "target diagnostic")
        rows.append(dict(offset=off, width=4, type=info & 0xffffffff, addend=add,
                         symbol=symbol, target_va=hex(dest)))
    return body, rows


def recorded(rows):
    out = []
    for row in rows:
        symbol = row["symbol"]
        for pattern, mask in BUILD_HASHES:
            symbol = pattern.sub(mask, symbol)
        out.append(dict(row, symbol=symbol))
    return out


def check_destinations(body, rows):
    actual = [START + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0]
              for r in rows]
    require(actual == DESTINATIONS, "wrong displacement")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    captured, fde = target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, rows = build(Path(tmp) / "first", captured)
        require((body, rows) == build(Path(tmp) / "second", captured), "build drift")
    result = compare(body, captured, rows)
    require(result["relocation_qualified"], "non-relocation difference")
    check_destinations(captured, rows)
    for off in [0, 0x60, 0x6e, 0x75]:
        bad = bytearray(captured)
        bad[off] ^= 1
        require(not compare(body, bad, rows)["relocation_qualified"], "missed instruction mutation")
    require(not compare(body, captured, rows[1:])["relocation_qualified"], "missing mask")
    for first in rows:
        bad = bytearray(captured)
        bad[first["offset"]] ^= 1
        try:
            check_destinations(bad, rows)
        except ValueError:
            continue
        raise ValueError("missed displacement mutation")
    report = dict(target_sha256=SHA, fde=fde, flags=FLAGS, builds=2,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  slots={hex(k): hex(v) for k, v in SLOTS.items()}, relocations=recorded(rows),
                  target_body_sha256=digest(captured), source_body_sha256=digest(body),
                  comparison=result, rejected_mutations=4 + 1 + len(rows))
    for name, value in [("records.json", (json.dumps(report, indent=2) + "\n").encode()),
                        ("body.bin", body)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, f"drift in {name}")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
