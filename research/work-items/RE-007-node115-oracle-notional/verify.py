"""RE-007 static replay of the oracle/size product at 0x4485840."""
import argparse
import json
from pathlib import Path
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
SRC = "src/clearinghouse/src/oracle_notional.rs"
BUILD = ["rustc", "+1.95.0", "--edition=2021", "-C", "opt-level=3",
         "-C", "overflow-checks=on", "-C", "lto=thin", "-C", "save-temps",
         str((HERE / "probe.rs").relative_to(ROOT))]
START, END = 0x4485840, 0x448599f
FIELDS = [(240, 4, 0x45547e0), (341, 2, 0x648ba20), (347, 9, 0x64df620)]


def section(obj, row):
    return obj[row["offset"]:row["offset"] + row["size"]]


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([*BUILD, "-o", Path(tmp) / "probe"], cwd=ROOT, check=True)
        path, = Path(tmp).glob("probe.probe.*.rcgu.o")
        obj = path.read_bytes()
        symbols = subprocess.check_output(["readelf", "-Ws", path], text=True)
    names = {int(line.split()[0][:-1]): line.split() for line in symbols.splitlines()
             if line.lstrip()[:1].isdigit()}
    secs = {s["name"]: s for s in sections(obj)}
    name, = [s for s in secs if s.startswith(".text.") and "8notional17h" in s]
    code = section(obj, secs[name])
    sym, = [row for row in names.values() if row[-1] == name[6:]]
    require(sym[3] == "FUNC" and int(sym[1], 16) == 0 and int(sym[2]) == len(code),
            "symbol extent")
    frames = section(obj, secs[".eh_frame"])
    rel = struct.iter_unpack("<QQq", section(obj, secs[".rela.eh_frame"]))
    pc, = [off for off, info, a in rel if names[info >> 32][-1] == name
           and a == 0 and info & 0xffffffff == 2]
    require(struct.unpack_from("<I", frames, pc + 4)[0] == len(code), "source FDE")
    relocs = []
    for off, info, addend in struct.iter_unpack("<QQq", section(obj, secs[".rela" + name])):
        dest = names[info >> 32][-1]
        kind = info & 0xffffffff
        if kind == 4:
            require("6lookup17h" in dest, "search symbol")
            helper = section(obj, secs[dest])
        elif kind == 9:
            require(dest.endswith("18panic_bounds_check"), "panic symbol")
        else:
            require(kind == 2 and dest.startswith(".data.rel.ro."), "Location")
        relocs.append(dict(offset=off, kind=kind, width=4, addend=addend))
    return code, relocs, helper


def check(code, target, relocs):
    require(relocs == [dict(offset=o, kind=k, width=4, addend=-4) for o, k, _ in FIELDS],
            "relocation inventory")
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
    fdes = eh_frame_records(image)[1]
    fde, = [r for r in fdes if r["start"] == START]
    lookup, = [r for r in fdes if r["start"] == 0x45547e0]
    require(fde["end"] == END and lookup["end"] == 0x4554901, "target FDEs")
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    target = image[START + delta:END + delta]
    dyn = {addr: value for addr, kind, value in struct.iter_unpack(
        "<QQq", section(image, secs[".rela.dyn"])) if kind == 8}
    require(dyn[0x64df620] == 0x1680cbf and dyn[0x64e7ca0] == START, "GOT")
    for call in (0x2c4f28d, 0x55bbddd, 0x55bc86d):
        pos = delta + call
        require(image[pos:pos+2] == b"\xff\x15" and
                call + 6 + struct.unpack_from("<i", image, pos + 2)[0] == 0x64e7ca0,
                "caller")
    data = secs[".data.rel.ro"]
    pos = data["offset"] + 0x648ba20 - data["address"]
    length, line, col = struct.unpack_from("<QII", image, pos + 8)
    ro = secs[".rodata"]
    pos = ro["offset"] + dyn[0x648ba20] - ro["address"]
    location = [image[pos:pos+length].decode(), line, col]
    require(location == ["l1/src/clearinghouse/oracle/oracle.rs", 433, 18], "oracle")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("LLVM version: 22.1.2" in version and "host: x86_64-unknown-linux-gnu" in version,
            "compiler")
    code, relocs, helper = build()
    require((code, relocs, helper) == build(), "rebuild drift")
    result = check(code, target, relocs)
    rejected = []
    for label, src, dst, fields in [
        ("short source", code[:-1], target, relocs),
        ("local divisor", code, target[:38] + bytes([target[38] ^ 1]) + target[39:], relocs),
        ("wrong search", code, target[:240] + bytes([target[240] ^ 1]) + target[241:], relocs),
        ("missing relocation", code, target, relocs[1:]),
    ]:
        try:
            check(src, dst, fields)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError(f"accepted {label}")
    record = dict(start=START, end=END, fde=fde, file_offset=START+delta,
                  source_offset=0, source_body_sha256=digest(code),
                  target_body_sha256=digest(target), relocations=relocs,
                  linked_operands=[hex(va) for _, _, va in FIELDS],
                  location=location, rejected=rejected, **result)
    original = image[lookup["start"]+delta:lookup["end"]+delta]
    gap = dict(fde=lookup, target_sha256=digest(original), source_sha256=digest(helper),
               source_bytes=len(helper), target_bytes=len(original))
    return code, dict(work_item=HERE.name, target=NODE, target_sha256=SHA,
                      compiler=version, build=BUILD, source_sha256=digest((ROOT / SRC).read_bytes()),
                      uncredited_search=gap, records=[record])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    code, records = measure()
    for name, content in [("source.hex", code.hex() + "\n"),
                          ("records.json", json.dumps(records, indent=2, sort_keys=True) + "\n")]:
        if args.write:
            (HERE / name).write_text(content)
        require((HERE / name).read_text() == content, f"{name} drift")
    print(HERE.name, SHA, "two builds, 339/339 non-relocation bytes, four corruptions rejected")
