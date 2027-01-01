"""RE-007 static replay of the position summary at 0x448b800."""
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
MODULES = ["position_summary", "margin_resolver", "margin_tiers", "margin_user_state"]
BUILD = ["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "-C", "opt-level=3",
         "-C", "overflow-checks=on", "--emit=obj", str((HERE / "probe.rs").relative_to(ROOT))]
START, END = 0x448b800, 0x448b967
TABLE = 0x7cf4cc
FIELDS = [(58, 2, TABLE), (160, 9, 0x64e6dc0), (172, 9, 0x64e8ba8),
          (239, 9, 0x64e6dc0), (251, 9, 0x64e9508), (299, 2, 0x648be00),
          (305, 9, 0x64df830), (332, 2, 0x648ba50), (347, 9, 0x64e4ea8)]
GOT = {
    0x64e6dc0: ("15margin_resolver7resolve17h", 0x3c43150),
    0x64e8ba8: ("16position_summary11maintenance17h", 0x38b54b0),
    0x64e9508: ("16position_summary8backstop17h", 0x38b5300),
    0x64df830: ("4core6option13unwrap_failed", 0x1680c10),
    0x64e4ea8: ("16position_summary17report_saturation17h", 0x4524e40),
}


def section(obj, row):
    return obj[row["offset"]:row["offset"] + row["size"]]


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([*BUILD, "-o", Path(tmp) / "probe"], cwd=ROOT, check=True)
        path = Path(tmp) / "probe"
        obj = path.read_bytes()
        symbols = subprocess.check_output(["readelf", "-Ws", path], text=True)
    names = {int(line.split()[0][:-1]): line.split() for line in symbols.splitlines()
             if line.lstrip()[:1].isdigit()}
    secs = {s["name"]: s for s in sections(obj)}
    name, = [s for s in secs if s.startswith(".text.") and "16position_summary7summary17h" in s]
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
        _, expected, linked = FIELDS[len(relocs)]
        require(kind == expected, "source relocation type")
        if kind == 9:
            require(GOT[linked][0] in dest, "source GOT symbol")
        elif linked == TABLE:
            require(dest == ".rodata." + name[6:], "source jump table")
        else:
            require(dest.startswith(".data.rel.ro.") and secs[dest]["size"] == 24,
                    "source Location")
        relocs.append(dict(offset=off, kind=kind, width=4, addend=addend))
    table = ".rodata." + name[6:]
    require(section(obj, secs[table]) == bytes(20), "jump table storage")
    arms = []
    for off, info, addend in struct.iter_unpack("<QQq", section(obj, secs[".rela" + table])):
        require(off == len(arms) * 4 and info & 0xffffffff == 2 and
                names[info >> 32][-1] == name, "jump relocation")
        arms.append(START + addend - off)
    return code, relocs, arms


def check(code, target, relocs, arms, jumps):
    require(arms == jumps == [0x448b8b0, 0x448b847, 0x448b890, 0x448b8df, 0x448b868],
            "five-way dispatch")
    require(relocs == [dict(offset=o, kind=k, width=4, addend=-4)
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
    require(fde["end"] == END, "target FDE")
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    target = image[START + delta:END + delta]
    dyn = {addr: value for addr, kind, value in struct.iter_unpack(
        "<QQq", section(image, secs[".rela.dyn"])) if kind == 8}
    for slot, (_, address) in GOT.items():
        require(dyn[slot] == address and any(r["start"] == address for r in fdes), "helper")
    call = 0x3beb901
    require(dyn[0x64e95d8] == START and image[call+delta:call+delta+2] == b"\xff\x15"
            and call + 6 + struct.unpack_from("<i", image, call+delta+2)[0] == 0x64e95d8,
            "available margin caller")
    ro = secs[".rodata"]
    pos = TABLE + ro["offset"] - ro["address"]
    jumps = [TABLE + a for a in struct.unpack_from("<5i", image, pos)]
    data = secs[".data.rel.ro"]
    locations = []
    for address in (0x648be00, 0x648ba50):
        pos = data["offset"] + address - data["address"]
        length, line, col = struct.unpack_from("<QII", image, pos + 8)
        ro = secs[".rodata"]
        pos = ro["offset"] + dyn[address] - ro["address"]
        locations.append([image[pos:pos+length].decode(), line, col])
    require(locations == [["l1/src/clearinghouse/position.rs", 204, 57],
                          ["l1/src/qtys/impl_ntl.rs", 70, 1]], "locations")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("LLVM version: 22.1.2" in version and "host: x86_64-unknown-linux-gnu" in version,
            "compiler")
    code, relocs, arms = build()
    require((code, relocs, arms) == build(), "rebuild drift")
    result = check(code, target, relocs, arms, jumps)
    rejected = []
    for label, src, dst, fields, table in [
        ("short source", code[:-1], target, relocs, jumps),
        ("mode", code, target[:96] + bytes([target[96] ^ 1]) + target[97:], relocs, jumps),
        ("wrong resolver", code, target[:160] + bytes([target[160] ^ 1]) + target[161:], relocs, jumps),
        ("missing relocation", code, target, relocs[1:], jumps),
        ("swapped jumps", code, target, relocs, jumps[:2] + [jumps[3], jumps[2], jumps[4]]),
    ]:
        try:
            check(src, dst, fields, arms, table)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError(f"accepted {label}")
    record = dict(start=START, end=END, fde=fde, file_offset=START+delta,
                  source_offset=0, source_body_sha256=digest(code),
                  target_body_sha256=digest(target), relocations=relocs,
                  linked_operands=[hex(va) for _, _, va in FIELDS],
                  locations=locations, jump_targets=arms, rejected=rejected, **result)
    sources = {f"src/clearinghouse/src/{m}.rs" for m in MODULES} | {BUILD[-1]}
    return code, dict(work_item=HERE.name, target=NODE, target_sha256=SHA,
                      compiler=version, build=BUILD, got=GOT,
                      sources={p: digest((ROOT / p).read_bytes()) for p in sorted(sources)},
                      records=[record])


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
    print(HERE.name, SHA, "two builds, 323/323 non-relocation bytes, five corruptions rejected")
