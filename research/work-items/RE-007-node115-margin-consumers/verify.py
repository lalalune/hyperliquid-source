"""Static RE-007 comparison of both #115 consumers of the inclusive tier range."""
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
PROBE = "research/work-items/RE-007-node115-position-summary/probe.rs"
BUILD = ["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "-C", "opt-level=3",
         "-C", "overflow-checks=on", "-C", "codegen-units=16", "--emit=obj", PROBE]
RANGE, PANIC, REPORT = 0x3cd80d0, 0x64df830, 0x64e4ea8
GOT = {PANIC: (0x1680c10, "4core6option13unwrap_failed"),
       REPORT: (0x4524e40, "16position_summary17report_saturation17h")}
LOCATIONS = {
    0x646ec08: ("alloc/src/collections/btree/navigate.rs", 94, 52),
    0x646ec20: ("alloc/src/collections/btree/navigate.rs", 95, 51),
    0x646e398: ("l1/src/qtys/impl_ntl.rs", 26, 1),
    0x646e368: ("l1/src/clearinghouse/margin_table.rs", 145, 105),
}
# Function, linked extent, caller displacement, GOT slot, source relocation offsets.
WINDOWS = [
    ("backstop", 0x38b5300, 0x38b54a9, 0x448b8fb, 0x64e9508,
     [46, 101, 107, 167, 173, 265, 275, 348, 354, 361, 369]),
    ("maintenance", 0x38b54b0, 0x38b55f3, 0x448b8ac, 0x64e8ba8,
     [46, 102, 108, 168, 174, 258, 266, 311, 317]),
]
DESTS = [RANGE, 0x646ec08, PANIC, 0x646ec20, PANIC, 0x646e398, REPORT,
         0x646e368, PANIC, 0x646e398, REPORT]


def section(data, s):
    return data[s["offset"]:s["offset"] + s["size"]]


def relocations(data):
    return struct.iter_unpack("<QQq", data)


def objects(directory):
    subprocess.run([*BUILD, "--out-dir", directory], cwd=ROOT, check=True)
    for path in sorted(Path(directory).glob("*.o")):
        data = path.read_bytes()
        rows = sections(data)
        secs = {s["name"]: section(data, s) for s in rows}
        symbols = subprocess.check_output(["readelf", "-Ws", path], text=True)
        names = {int(line.split()[0][:-1]): line.split() for line in symbols.splitlines()
                 if line.lstrip()[:1].isdigit()}
        yield rows, secs, names


def build():
    with tempfile.TemporaryDirectory() as tmp:
        units = list(objects(tmp))
    # Local ThinLTO can import a Location from another codegen unit.
    locations = {}
    for rows, secs, names in units:
        for sym in names.values():
            if sym[3] == "OBJECT" and sym[2] == "24" and sym[6].isdigit():
                locations[sym[-1]] = secs[rows[int(sym[6])]["name"]]
    result = []
    for func, *_, offsets in WINDOWS:
        marker = f"16position_summary{len(func)}{func}17h"
        (name, secs, names), = [(n, s, syms) for _, s, syms in units for n in s
                                if n.startswith(".text.") and marker in n]
        code = secs[name]
        sym, = [v for v in names.values() if v[-1] == name[6:]]
        require(sym[3] == "FUNC" and int(sym[1], 16) == 0 and int(sym[2]) == len(code),
                "source symbol extent")
        pc, = [off for off, info, a in relocations(secs[".rela.eh_frame"])
               if names[info >> 32][-1] == name and a == 0 and info & 0xffffffff == 2]
        require(struct.unpack_from("<I", secs[".eh_frame"], pc + 4)[0] == len(code),
                "source FDE extent")
        fields = []
        for off, info, addend in relocations(secs[".rela" + name]):
            symbol = names[info >> 32][-1]
            dest = DESTS[len(fields)]
            if dest == RANGE:
                require("16position_summary10tier_range17h" in symbol, "range helper")
            elif dest in GOT:
                require(GOT[dest][1] in symbol, "GOT helper")
            else:
                loc = secs.get(symbol, locations.get(symbol, b""))
                require(len(loc) == 24, "source Location")
                if dest in (0x646ec08, 0x646ec20):
                    require(struct.unpack_from("<II", loc, 16) == LOCATIONS[dest][1:],
                            "alloc call site")
            fields.append(dict(offset=off, kind=info & 0xffffffff, width=4, addend=addend))
        result.append((code, fields))
    return result


def check(code, target, fields, start, offsets):
    expected = [dict(offset=o, kind=4 if d == RANGE else 9 if d in GOT else 2,
                     width=4, addend=-4) for o, d in zip(offsets, DESTS)]
    require(fields == expected, "relocation inventory")
    result = compare(code, target, fields)
    require(result["relocation_qualified"], "instruction mismatch")
    for off, dest in zip(offsets, DESTS):
        require(start + off + 4 + struct.unpack_from("<i", target, off)[0] == dest,
                "linked destination")
    return result


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def measure():
    image = (ROOT / NODE).read_bytes()
    require(digest(image) == SHA, "wrong target")
    secs = {s["name"]: s for s in sections(image)}
    fdes = {r["start"]: r for r in eh_frame_records(image)[1]}
    dyn = {addr: value for addr, kind, value in relocations(section(image, secs[".rela.dyn"]))
           if kind == 8}
    require(RANGE in fdes, "range FDE")
    for slot, (addr, _) in GOT.items():
        require(dyn[slot] == addr and addr in fdes, "helper FDE")
    for va, (suffix, line, col) in LOCATIONS.items():
        data, ro = secs[".data.rel.ro"], secs[".rodata"]
        pos = data["offset"] + va - data["address"]
        length, l, c = struct.unpack_from("<QII", image, pos + 8)
        pos = ro["offset"] + dyn[va] - ro["address"]
        require(image[pos:pos+length].decode().endswith(suffix) and (l, c) == (line, col),
                "target Location")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require(version.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in version
            and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    built = build()
    require(built == build(), "rebuild drift")
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    bodies, records = bytearray(), []
    for window, (code, fields) in zip(WINDOWS, built, strict=True):
        func, start, end, caller, slot, offsets = window
        require(fdes[start]["end"] == end, "target FDE")
        require(dyn[slot] == start and image[caller+delta-2:caller+delta] == b"\xff\x15"
                and caller + 4 + struct.unpack_from("<i", image, caller+delta)[0] == slot,
                "position summary caller")
        target = image[start+delta:end+delta]
        result = check(code, target, fields, start, offsets)
        rejected = []
        for label, src, dst, rel in [
            ("short source", code[:-1], target, fields),
            ("instruction", flip(code, 0), target, fields),
            ("range call", code, flip(target, offsets[0]), fields),
            ("panic location", code, flip(target, offsets[1]), fields),
            ("report slot", code, flip(target, offsets[6]), fields),
            ("missing relocation", code, target, fields[1:]),
        ]:
            try:
                check(src, dst, rel, start, offsets)
            except ValueError:
                rejected.append(label)
            else:
                raise ValueError(f"accepted {label}")
        records.append(dict(function=func, start=start, end=end, fde=fdes[start],
                            file_offset=start+delta, caller=caller-2, caller_slot=slot,
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target_body_sha256=digest(target), relocations=fields,
                            linked_operands=[hex(d) for d in DESTS[:len(fields)]],
                            rejected=rejected, **result))
        bodies.extend(code)
    modules = ["position_summary", "margin_resolver", "margin_tiers", "margin_user_state"]
    paths = [PROBE] + [f"src/clearinghouse/src/{m}.rs" for m in modules]
    return bodies, dict(work_item=HERE.name, target=NODE, target_sha256=SHA,
                        compiler=version, build=BUILD, got=GOT, locations=LOCATIONS,
                        sources={p: digest((ROOT / p).read_bytes()) for p in paths},
                        records=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    code, doc = measure()
    for name, content in [("source.hex", code.hex() + "\n"),
                          ("records.json", json.dumps(doc, indent=2, sort_keys=True) + "\n")]:
        if args.write:
            (HERE / name).write_text(content)
        require((HERE / name).read_text() == content, f"{name} drift")
    print(HERE.name, SHA, "two identical builds")
    for r in doc["records"]:
        print(hex(r["start"]), r["bytes"], "bytes,", r["raw_equal_bytes"], "raw equal,",
              r["equal_non_relocation_bytes"], "equal outside relocations, rejected", r["rejected"])
