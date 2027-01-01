"""RE-007 static replay of the margin resolver at 0x3c43150."""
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
SRC = "src/clearinghouse/src/margin_resolver.rs"
BUILD = ["rustc", "+1.95.0", "--edition=2021", "-C", "opt-level=3",
         "-C", "overflow-checks=on", "-C", "lto=thin", "-C", "save-temps",
         str((HERE / "probe.rs").relative_to(ROOT))]
START, END = 0x3c43150, 0x3c432f4
FIELDS = [
    (27, 2, 0x64fd8f0), (46, 2, 0x64fb8f0), (221, 4, 0x4556c50),
    (337, 2, 0x64fb8f0), (359, 2, 0x64fd8f0), (366, 2, 0x646ea10),
    (373, 2, 0x646ea38), (395, 9, 0x64df9f0), (410, 2, 0x64768c0),
    (416, 9, 0x64df830),
]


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
    name, = [s for s in secs if s.startswith(".text.") and "7resolve17h" in s]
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
            require(dest.endswith("4Once4call" if off == 395 else "13unwrap_failed"),
                    "GOT symbol")
        elif off in (27, 46, 337, 359):
            require("8BUILTINS17h" in dest and secs[dest]["size"] == 0x2008, "built-ins")
        else:
            require(kind == 2 and dest.startswith(".data.rel.ro."), "vtable or Location")
        relocs.append(dict(offset=off, kind=kind, width=4, addend=addend))
    return code, relocs, helper


def check(code, target, relocs):
    require(relocs == [dict(offset=o, kind=k, width=4, addend=8188 if o in (27, 359) else -4)
                       for o, k, _ in FIELDS],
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
    lookup, = [r for r in fdes if r["start"] == 0x4556c50]
    require(fde["end"] == END and lookup["end"] == 0x4556d6b, "target FDEs")
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    target = image[START + delta:END + delta]
    dyn = {addr: value for addr, kind, value in struct.iter_unpack(
        "<QQq", section(image, secs[".rela.dyn"])) if kind == 8}
    require(dyn[0x64df9f0] == 0x5c87d50 and dyn[0x64df830] == 0x1680c10
            and dyn[0x64e6dc0] == START, "GOT")
    require((dyn[0x646ea28], dyn[0x646ea30], dyn[0x64fb8f0]) ==
            (0x38df550, 0x38db280, 0x38dfb50), "Once vtable and initializer")
    for call in (0x297c489, 0x2c80205, 0x2f0642b):
        pos = delta + call
        require(image[pos:pos+2] == b"\xff\x15" and
                call + 6 + struct.unpack_from("<i", image, pos + 2)[0] == 0x64e6dc0,
                "caller")
    data = secs[".data.rel.ro"]
    locations = []
    for address in (0x646ea38, 0x64768c0):
        pos = data["offset"] + address - data["address"]
        length, line, col = struct.unpack_from("<QII", image, pos + 8)
        ro = secs[".rodata"]
        pos = ro["offset"] + dyn[address] - ro["address"]
        locations.append([image[pos:pos+length].decode(), line, col])
    require(locations[0][0].endswith("library/std/src/sync/once.rs")
            and locations[0][1:] == [219, 20]
            and locations[1] == ["l1/src/perp_meta.rs", 247, 72], "locations")

    init, = [r for r in fdes if r["start"] == 0x38dfb50]
    require(init["end"] == 0x38e00fa, "initializer extent")
    init_body = image[init["start"] + delta:init["end"] + delta]
    require(struct.unpack_from("<4Q", image, 0x458820) == (0, 8, 0, 0), "empty storage")
    # Check the immediate operands of the initialization loop and final copy.
    for va, expected in ((0x38dfbe8, 1), (0x38dfc3d, 255), (0x38e007c, 8192)):
        require(struct.unpack_from("<I", image, va + delta)[0] == expected, "initialization")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("LLVM version: 22.1.2" in version and "host: x86_64-unknown-linux-gnu" in version,
            "compiler")
    code, relocs, helper = build()
    require((code, relocs, helper) == build(), "rebuild drift")
    result = check(code, target, relocs)
    rejected = []
    for label, src, dst, fields in [
        ("short source", code[:-1], target, relocs),
        ("id threshold", code, target[:15] + bytes([target[15] ^ 1]) + target[16:], relocs),
        ("wrong search", code, target[:221] + bytes([target[221] ^ 1]) + target[222:], relocs),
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
                  locations=locations, rejected=rejected, **result)
    original = image[lookup["start"]+delta:lookup["end"]+delta]
    gap = dict(fde=lookup, target_sha256=digest(original), source_sha256=digest(helper),
               source_bytes=len(helper), target_bytes=len(original))
    return code, dict(work_item=HERE.name, target=NODE, target_sha256=SHA,
                      compiler=version, build=BUILD, source_sha256=digest((ROOT / SRC).read_bytes()),
                      initializer=dict(fde=init, sha256=digest(init_body)),
                      tiers_sha256=digest((ROOT / "src/clearinghouse/src/margin_tiers.rs").read_bytes()),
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
    print(HERE.name, SHA, "two builds, 380/380 non-relocation bytes, four corruptions rejected")
