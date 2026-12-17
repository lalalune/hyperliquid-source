"""Static RE-007 comparison of the #115 first-tier reader. No node execution."""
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

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = "src/clearinghouse/src/margin_tiers.rs"
BUILD = ["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "-C", "opt-level=3",
         "-C", "overflow-checks=on", "--emit=obj", SRC]
START, END = 0x38b4e20, 0x38b4f7a
# Operand offset, x86-64 ELF type, linked displacement destination.
FIELDS = [(319, 2, 0x646ebd8), (325, 9, 0x64df830),
          (334, 2, 0x646e380), (340, 9, 0x64df830)]


def section(data, row):
    return data[row["offset"]:row["offset"] + row["size"]]


def compile_reader(path):
    subprocess.run([*BUILD, "-o", path], cwd=ROOT, check=True)
    obj = path.read_bytes()
    secs = {s["name"]: s for s in sections(obj)}
    name, = [s for s in secs if s.startswith(".text.") and "10first_tier" in s]
    code = section(obj, secs[name])
    frames = subprocess.check_output(["readelf", "-wf", path], text=True)
    require(re.findall(r"FDE cie=.* pc=(\w+)\.\.(\w+)", frames) ==
            [("0000000000000000", f"{len(code):016x}")], "source FDE")
    symbols = subprocess.check_output(["readelf", "-Ws", path], text=True)
    funcs = [line.split() for line in symbols.splitlines() if " FUNC " in line]
    sym, = funcs
    require(sym[-1] == name[6:] and int(sym[1], 16) == 0 and
            int(sym[2]) == len(code), "source symbol extent")
    rela = section(obj, secs[".rela" + name])
    relocations = []
    for off, info, addend in struct.iter_unpack("<QQq", rela):
        symbol, = [line.split()[-1] for line in symbols.splitlines()
                   if line.strip().startswith(f"{info >> 32}:")]
        kind = info & 0xffffffff
        if kind == 9:
            require(symbol.endswith("4core6option13unwrap_failed"), "unexpected panic")
        else:
            require(kind == 2 and symbol.startswith(".data.rel.ro."), "unexpected data")
            if off == 319:
                require(struct.unpack_from("<II", section(obj, secs[symbol]), 16) ==
                        (534, 47), "alloc source location")
        relocations.append(dict(offset=off, kind=kind, width=4, addend=addend))
    return code, relocations


def check(code, target, relocs):
    expected = [dict(offset=o, kind=k, width=4, addend=-4) for o, k, _ in FIELDS]
    require(relocs == expected, "relocation inventory")
    result = compare(code, target, relocs)
    require(result["relocation_qualified"], "instruction mismatch")
    for off, _, va in FIELDS:
        require(START + off + 4 + struct.unpack_from("<i", target, off)[0] == va,
                "linked destination")
    return result


def measure():
    image = (ROOT / NODE).read_bytes()
    require(digest(image) == SHA, "wrong target")
    secs = {s["name"]: s for s in sections(image)}
    fde, = [r for r in eh_frame_records(image)[1] if r["start"] == START]
    require(fde["end"] == END, "target FDE")
    text = secs[".text"]
    offset = text["offset"] + START - text["address"]
    target = image[offset:offset + END - START]
    dyn = {addr: value for addr, kind, value in struct.iter_unpack(
        "<QQq", section(image, secs[".rela.dyn"])) if kind == 8}
    require(dyn[0x64df830] == 0x1680c10 and dyn[0x64e94f8] == START, "GOT")
    for call in (0x447ff91, 0x44802b8):
        pos = offset + call - START
        require(image[pos:pos+2] == b"\xff\x15" and
                call + 6 + struct.unpack_from("<i", image, pos + 2)[0] == 0x64e94f8,
                "caller")
    locations = []
    for addr in (0x646ebd8, 0x646e380):
        data = secs[".data.rel.ro"]
        pos = data["offset"] + addr - data["address"]
        length, line, col = struct.unpack_from("<QII", image, pos + 8)
        ro = secs[".rodata"]
        pos = ro["offset"] + dyn[addr] - ro["address"]
        locations.append([hex(addr), image[pos:pos+length].decode(), line, col])
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("LLVM version: 22.1.2" in version and "host: x86_64-unknown-linux-gnu" in version,
            "compiler")
    with tempfile.TemporaryDirectory() as tmp:
        code, relocs = compile_reader(Path(tmp) / "one.o")
        require((code, relocs) == compile_reader(Path(tmp) / "two.o"), "rebuild drift")
    result = check(code, target, relocs)
    rejected = []
    for label, src, dst, fields in [
        ("short source", code[:-1], target, relocs),
        ("instruction", bytes([code[0] ^ 1]) + code[1:], target, relocs),
        ("redirected GOT", code, target[:325] + bytes([target[325] ^ 1]) + target[326:], relocs),
        ("missing relocation", code, target, relocs[1:]),
    ]:
        try:
            check(src, dst, fields)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError(f"accepted {label}")
    record = dict(start=START, end=END, fde=fde, file_offset=offset,
                  source_offset=0, source_body_sha256=digest(code),
                  target_body_sha256=digest(target), relocations=relocs,
                  linked_operands=[hex(va) for _, _, va in FIELDS],
                  locations=locations, rejected=rejected, **result)
    return code, dict(work_item=HERE.name, target=NODE, target_sha256=SHA,
                      compiler=version, build=BUILD, source_sha256=digest((ROOT / SRC).read_bytes()),
                      records=[record])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    code, records = measure()
    for name, content in [("source.hex", code.hex() + "\n"),
                          ("records.json", json.dumps(records, indent=2) + "\n")]:
        if args.write:
            (HERE / name).write_text(content)
        require((HERE / name).read_text() == content, f"{name} drift")
    print(HERE.name, SHA, "two builds, 330/330 non-relocation bytes, four corruptions rejected")
