"""RE-010 #3919. Rebuild the begin-block BTreeMap drop and bind all three direct calls."""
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
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, require
from census import object_functions
from compare import object_operands

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x247A840, 0x247A8F0
NEXT, DROP = 0x244EA80, 0x243A410
FREE = 0x64DF4A0
CALLS = [(0x2BDF8F0, 0x2BEAAB9, 0xE8, 0x2C8C860), (0x2C8C860, 0x2C8C879, 0xE9, START)]
FIELDS = [(98, NEXT), (143, DROP), (154, NEXT)]


def build(out):
    env = dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--quiet",
                    "--manifest-path", HERE / "Cargo.toml", "--lib", "--target-dir", out, "--",
                    "-Csave-temps"], check=True, env=env, cwd=ROOT)
    found = {}
    for path in sorted((out / "release/deps").glob("exch.exch.*.rcgu.o")):
        obj = path.read_bytes()
        for names, body, rela in object_functions(obj):
            for name in names:
                if "drop_in_place" in name and "BTreeMap$LT$u64$C$exch..E104" in name:
                    key = START
                elif name.startswith("_ZN4exch7release17h"):
                    key = DROP
                elif "IntoIter" in name and "10dying_next17h" in name:
                    key = NEXT
                else:
                    continue
                require(key not in found, "ambiguous symbol")
                ops = [op[:4] for op in object_operands(obj, name)]
                require([op[:3] for op in ops] == list(rela), "incomplete RELA")
                found[key] = (name, body, ops)
    require(set(found) == {START, DROP, NEXT}, "missing probe symbol")
    return found


def read(image, address, size):
    off = image.offset(address)
    return image.blob[off:off+size]


def check_site(insn, pc, opcode, addr):
    require(insn[0] == opcode and pc+5+struct.unpack_from("<i", insn, 1)[0] == addr, "caller")


def check(body, linked, ops, symbols):
    require(len(body) == len(linked) == END-START, "extent")
    require(ops == [(i, 4, -4, symbols[dest]) for i, dest in FIELDS], "source RELA")
    masks = []
    for off, dest in FIELDS:
        require(body[off-1:off+4] == b"\xe8" + bytes(4), "source call")
        require(START+off+4+struct.unpack_from("<i", linked, off)[0] == dest, "callee")
        masks.append(dict(offset=off, width=4, kind=4, addend=-4))
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instructions")
    return masks, metrics


def reject(reason, func, *args):
    try:
        func(*args)
    except ValueError as exc:
        require(str(exc) == reason, "unexpected rejection")
        return
    raise ValueError("missed corruption " + reason)


def check_helpers(image, found):
    # This independent sysroot record identifies the next-entry helper. Its
    # instruction order in the local probe differs and earns no body credit.
    census = HERE.parent / "RE-002-node115-wave20-sysroot-mono-census"
    row, = [r for r in json.loads((census / "windows.json").read_text())["records"]
            if r["start"] == NEXT]
    require(image.exact_fde(NEXT) == (NEXT, row["end"]) == (NEXT, 0x244EE2A), "next extent")
    name, local, _ = found[NEXT]
    require(name.split("17h")[0] == row["symbol"].split("17h")[0], "next symbol")
    target = read(image, NEXT, row["end"]-NEXT)
    start = row["source_offset"]
    prior = (census / "bodies.bin").read_bytes()[start:start+len(target)]
    require(digest(prior) == row["source_body_sha256"] and
            compare(prior, target, row["relocations"])["relocation_qualified"], "next witness")
    print("dying_next", hex(NEXT), "sysroot witness", row["symbol"], "local raw equal", local == target)
    require(image.exact_fde(DROP) == (DROP, 0x243A4CD), "value drop extent")
    _, body, ops = found[DROP]
    offsets = [32, 57, 82, 106, 175]
    require(ops == [(i, 9, -4, "_rjem_sdallocx") for i in offsets], "value deallocations")
    got = image.named[".got"]
    require(got["address"] <= FREE <= got["address"]+got["size"]-8, "free slot")
    require([tuple(r) for r in image.relocations() if r[0] == FREE] == [(FREE, 8, 0x635DE30, 0)]
            and image.exact_fde(0x635DE30) == (0x635DE30, 0x635DED5), "free target")
    linked = read(image, DROP, 189)
    for i in offsets:
        opcode = {106: b"\x4c\x8b\x2d", 175: b"\xff\x25"}.get(i, b"\xff\x15")
        require(body[i-len(opcode):i+4] == opcode + bytes(4) and
                DROP+i+4+struct.unpack_from("<i", linked, i)[0] == FREE, "free call")
    result = compare(body, linked, [dict(offset=i, width=4, kind=9, addend=-4) for i in offsets])
    require(result["relocation_qualified"], "value drop")
    print("value drop", hex(DROP), result, "5 _rjem_sdallocx references to", hex(FREE))


def main(save):
    image = load_image(expected=TARGET)
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, TARGET, version)
    require(image.exact_fde(START) == (START, END), "map drop FDE")
    for owner, site, opcode, target in CALLS:
        require(image.fde(site)[0] == owner, "caller FDE")
        code = read(image, site, 5)
        check_site(code, site, opcode, target)
        reject("caller", check_site, code, site, opcode, target+1)
        print(hex(site), code.hex(), "->", hex(target))
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        found = build(Path(d) / "one")
        require(found == build(Path(d) / "two"), "clean builds differ")
    check_helpers(image, found)
    symbols = {k: v[0] for k, v in found.items()}
    name, body, ops = found[START]
    linked = read(image, START, END-START)
    masks, metrics = check(body, linked, ops, symbols)
    print("Two clean builds agree", name, metrics)
    fields = {off+j for off, _ in FIELDS for j in range(4)}
    for i in range(len(linked)):
        bad = bytearray(linked)
        bad[i] ^= 1
        reject("callee" if i in fields else "instructions", check, body, bytes(bad), ops, symbols)
    for j, (off, dest) in enumerate(FIELDS):
        other = DROP if dest == NEXT else NEXT
        bad = bytearray(linked)
        struct.pack_into("<i", bad, off, other-START-off-4)
        reject("callee", check, body, bytes(bad), ops, symbols)
        wrong = ops.copy()
        wrong[j] = (off, 4, -4, symbols[other])
        reject("source RELA", check, body, linked, wrong, symbols)
        print(hex(START+off-1), symbols[dest], "->", hex(dest))
    print("Rejected 176 byte mutations, 3 swapped targets, 3 swapped symbols and 2 shifted caller targets")
    record = dict(target_sha256=TARGET, start=START, end=END, symbol=name, rustc=version,
                  target_hex=linked.hex(), target_body_sha256=digest(linked), source_body_sha256=digest(body),
                  relocations=masks, bindings=[(i, symbols[a], a) for i, a in FIELDS], calls=CALLS,
                  comparison=metrics)
    for filename, value in [("bindings.json", json.dumps(record, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())]:
        if save:
            (HERE / filename).write_text(value + "\n")
        require((HERE / filename).read_text() == value + "\n", "archive mismatch " + filename)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    main(parser.parse_args().save)
