"""RE-010 #3919. Compare the String-key L1Map dedup helper against node #115."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROBE = HERE.parent / "RE-010-i3919-exchange-l1map-try-collect-outlined/probe"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, require
from census import object_functions
from compare import object_operands

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x231A5E0, 0x231A796
BCMP, FREE = 0x64DF9F8, 0x64DF4A0
SITES = [(137, "bcmp", BCMP), (201, "_rjem_sdallocx", FREE),
         (323, "bcmp", BCMP), (401, "_rjem_sdallocx", FREE)]
CALLS = [(0x28CD7A0, 0x28D2835, 0x27854B0), (0x27854B0, 0x278550F, 0x2CFCF00),
         (0x2CFCF00, 0x2CFCF66, START)]


def build(out):
    env = dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", PROBE / "Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", out, "--", "-Csave-temps"], check=True, cwd=ROOT, env=env)
    candidates, calls = [], []
    for path in (out / "release/deps").glob("exch.exch.*.rcgu.o"):
        obj = path.read_bytes()
        for names, body, rela in object_functions(obj):
            for name in names:
                if "L1Map" in name and "9from_iter" in name:
                    calls.extend(op[3] for op in object_operands(obj, name) if op[:3] == (103, 4, -4))
                if "8dedup_by" in name:
                    ops = [op[:4] for op in object_operands(obj, name)]
                    require([op[:3] for op in ops] == list(rela), "incomplete RELA")
                    candidates.append((name, body, ops))
    require(len(calls) == 1, "ambiguous FromIterator call")
    result, = [c for c in candidates if c[0] == calls[0]]
    return result


def check_slots(image):
    got = image.named[".got"]
    entries = {address: (kind, addend, index) for address, kind, addend, index in image.relocations()
               if address in (BCMP, FREE)}
    for slot in (BCMP, FREE):
        require(slot % 8 == 0 and 0 <= slot - got["address"] <= got["size"] - 8, "outside GOT")
    kind, addend, index = entries[BCMP]
    require((kind, addend) == (6, 0), "expected GLOB_DAT")
    symbol = image.named[".dynsym"]["offset"] + 24 * index
    name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, symbol)[0]
    require(image.blob[name:name+5] == b"bcmp\0", "wrong import")
    require(entries[FREE] == (8, 0x635DE30, 0), "wrong RELATIVE allocation helper")
    require(image.exact_fde(0x635DE30) == (0x635DE30, 0x635DED5), "free FDE")


def check_call(site, code, target):
    require(code[0] == 0xE8 and site + 5 + struct.unpack_from("<i", code, 1)[0] == target, "caller")


def check(body, ops, target):
    require(len(body) == len(target) == END - START, "extent")
    require(ops == [(off, 9, -4, name) for off, name, _ in SITES], "source RELA")
    masks = []
    for off, name, slot in SITES:
        require(body[off-2:off+4] == b"\xff\x15" + bytes(4), "source call")
        require(START + off + 4 + struct.unpack_from("<i", target, off)[0] == slot, "GOT destination")
        masks.append(dict(offset=off, kind=9, addend=-4, width=4))
    metrics = compare(body, target, masks)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return masks, metrics


def reject(reason, func, *args):
    try:
        func(*args)
    except ValueError as exc:
        require(str(exc) == reason, "unexpected rejection")
        return
    raise ValueError("missed corruption " + reason)


def check_registration(body, target, masks):
    archive = HERE.parent / "RE-001-node115-exact-copy-registration/strict.json"
    row, = [r for r in json.loads(archive.read_text())["records"] if r["start"] == START]
    require(row["end"] == END and row["target_body_sha256"] == digest(target), "copy target")
    require((row["component"], row["dependency"]) == ("exchange", "rust-alloc"), "copy attribution")
    source = row["source"]
    require(source["encoding"] == "hex" and source["length"] == len(body), "copy extent")
    data = bytes.fromhex((ROOT / source["path"]).read_text())
    off = source["offset"]
    require(data[off:off+len(body)] == body and source["body_sha256"] == digest(body), "copy source")
    require(row["relocations"] == masks, "copy RELA")
    require(row["referents"] == [[i, "d", slot, slot] for i, _, slot in SITES], "copy slots")
    print("Confirmed exact-copy source, target, RELA and GOT destinations for", hex(START))


def main(save):
    print(HERE.name, TARGET)
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(version)
    image = load_image(expected=TARGET)
    require(image.exact_fde(START) == (START, END), "helper FDE")
    check_slots(image)
    for owner, site, target in CALLS:
        require(image.fde(site)[0] == owner, "caller FDE")
        image.exact_fde(target)
        off = image.offset(site)
        code = image.blob[off:off+5]
        check_call(site, code, target)
        reject("caller", check_call, site, code, target + 1)
        print(hex(site), code.hex(), "->", hex(target))
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        first = build(Path(d) / "one")
        require(first == build(Path(d) / "two"), "clean builds differ")
    symbol, body, ops = first
    offset = image.offset(START)
    target = image.blob[offset:offset+END-START]
    masks, metrics = check(body, ops, target)
    check_registration(body, target, masks)
    print("Two clean builds agree", symbol, metrics)
    fields = {off+j for off, _, _ in SITES for j in range(4)}
    for at in range(len(target)):
        changed = bytearray(target)
        changed[at] ^= 1
        reject("GOT destination" if at in fields else "instruction mismatch", check, body, ops, bytes(changed))
    for j, (off, name, slot) in enumerate(SITES):
        other = SITES[j ^ 1]
        changed = bytearray(target)
        struct.pack_into("<i", changed, off, other[2] - START - off - 4)
        reject("GOT destination", check, body, ops, bytes(changed))
        wrong = ops.copy()
        wrong[j] = (off, 9, -4, other[1])
        reject("source RELA", check, body, wrong, target)
        print(hex(START+off-2), name, "GOT", hex(slot))
    print("Rejected 438 byte mutations, 4 swapped GOT slots, 4 swapped symbols, 3 shifted call targets")
    record = dict(target_sha256=TARGET, start=START, end=END, symbol=symbol, rustc=version,
                  target_hex=target.hex(), target_body_sha256=digest(target), source_body_sha256=digest(body),
                  relocations=masks, bindings=SITES, calls=CALLS, comparison=metrics)
    for name, value in [("bindings.json", json.dumps(record, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())]:
        if save:
            (HERE / name).write_text(value + "\n")
        require((HERE / name).read_text() == value + "\n", "archive mismatch " + name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    main(parser.parse_args().save)
