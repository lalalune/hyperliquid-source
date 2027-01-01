"""Static RE-007 comparison of the four #115 leverage-limit folds."""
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
PROBE = f"research/work-items/{HERE.name}/probe.rs"
BUILD = ["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "-C", "opt-level=3",
         "-C", "overflow-checks=on", "-C", "codegen-units=16", "--emit=obj", PROBE]
MODULES = ["margin_comparison", "position_summary", "margin_resolver", "margin_tiers",
           "margin_user_state"]
PARENT = (0x38b5600, 0x38b5969)
TREE_NEXT, RANGE, PANIC, UNWRAP = 0x37c9030, 0x3cd80d0, 0x64df830, 0x1680c10
LOCATIONS = {
    0x646ec08: ("alloc/src/collections/btree/navigate.rs", 94, 52),
    0x646ec20: ("alloc/src/collections/btree/navigate.rs", 95, 51),
    0x646e368: ("l1/src/clearinghouse/margin_table.rs", 145, 105),
}
DESTS = [TREE_NEXT, RANGE, 0x646ec08, PANIC, 0x646ec20, PANIC, 0x646e368, PANIC]
HELPERS = {TREE_NEXT: "collections..btree..map..Iter$LT$K$C$V$GT$",
           RANGE: "16position_summary10tier_range17h", PANIC: "4core6option13unwrap_failed"}
KINDS = {TREE_NEXT: 4, RANGE: 4, PANIC: 9}
# Function, extent, parent call displacement, offset of the range call.
# The order is the parent's call order, in the target and in the source object.
WINDOWS = [
    ("left rows, any higher", 0x37c1b60, 0x37c1d41, 0x38b5832, 210),
    ("left rows, any lower", 0x37c0890, 0x37c0a71, 0x38b58ff, 210),
    ("right rows, any higher", 0x37c0bf0, 0x37c0dd1, 0x38b5921, 206),
    ("right rows, any lower", 0x37c0de0, 0x37c0fc1, 0x38b594b, 206),
]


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


def function(units, symbol):
    (secs, names), = [(s, n) for _, s, n in units if ".text." + symbol in s]
    code = secs[".text." + symbol]
    sym, = [v for v in names.values() if v[-1] == symbol]
    require(sym[3] == "FUNC" and int(sym[1], 16) == 0 and int(sym[2]) == len(code),
            "source symbol extent")
    pc, = [off for off, info, a in relocations(secs[".rela.eh_frame"])
           if names[info >> 32][-1] == ".text." + symbol and a == 0
           and info & 0xffffffff == 2]
    require(struct.unpack_from("<I", secs[".eh_frame"], pc + 4)[0] == len(code),
            "source FDE extent")
    fields = [(off, info & 0xffffffff, names[info >> 32][-1], addend)
              for off, info, addend in relocations(secs[".rela.text." + symbol])]
    return code, fields, secs


def build():
    with tempfile.TemporaryDirectory() as tmp:
        units = list(objects(tmp))
    # Local ThinLTO can import a Location from another codegen unit.
    locations = {}
    for rows, secs, names in units:
        for sym in names.values():
            if sym[3] == "OBJECT" and sym[2] == "24" and sym[6].isdigit():
                locations[sym[-1]] = secs[rows[int(sym[6])]["name"]]
    parent, = [n[6:] for _, secs, _ in units for n in secs
               if n.startswith(".text.") and "17margin_comparison16compare_leverage17h" in n]
    parent_code, calls, _ = function(units, parent)
    folds = [c[2] for c in calls]
    require(len(set(folds)) == 4 and all(c[1] == 4 and "adapters..map..Map" in c[2]
            and "8try_fold17h" in c[2] for c in calls), "source parent calls")
    result = []
    for symbol in folds:
        code, raw, secs = function(units, symbol)
        fields = []
        for (off, kind, name, addend), dest in zip(raw, DESTS, strict=True):
            if dest in HELPERS:
                require(HELPERS[dest] in name, "source helper")
            else:
                loc = secs.get(name, locations.get(name, b""))
                require(len(loc) == 24, "source Location")
                if dest != 0x646e368:
                    require(struct.unpack_from("<II", loc, 16) == LOCATIONS[dest][1:],
                            "alloc call site")
            fields.append(dict(offset=off, kind=kind, width=4, addend=addend))
        result.append((code, fields))
    return parent_code, result


def check(code, target, fields, start, call):
    offsets = [148, call, 441, 447, 454, 460, 469, 475]
    require(fields == [dict(offset=o, kind=KINDS.get(d, 2), width=4, addend=-4)
                       for o, d in zip(offsets, DESTS)], "relocation inventory")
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
    require({TREE_NEXT, RANGE, UNWRAP} <= fdes.keys() and dyn[PANIC] == UNWRAP, "helpers")
    require(fdes[PARENT[0]]["end"] == PARENT[1], "parent FDE")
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
    parent_code, built = build()
    require((parent_code, built) == build(), "rebuild drift")
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    targets = [image[w[1]+delta:w[2]+delta] for w in WINDOWS]
    bodies, records = bytearray(), []
    for i, (window, (code, fields)) in enumerate(zip(WINDOWS, built, strict=True)):
        name, start, end, caller, call = window
        require(fdes[start]["end"] == end, "target FDE")
        require(image[caller+delta-1] == 0xe8 and caller + 4
                + struct.unpack_from("<i", image, caller+delta)[0] == start, "parent call")
        target = targets[i]
        result = check(code, target, fields, start, call)
        rejected = []
        controls = [
            ("short source", code[:-1], target, fields),
            ("instruction", flip(code, 0), target, fields),
            ("tree iterator call", code, flip(target, 148), fields),
            ("range call", code, flip(target, call), fields),
            ("panic location", code, flip(target, 469), fields),
            ("missing relocation", code, target, fields[1:]),
        ] + [(f"body of fold {j + 1}", other, target, rel)
             for j, (other, rel) in enumerate(built) if j != i]
        for label, src, dst, rel in controls:
            try:
                check(src, dst, rel, start, call)
            except ValueError:
                rejected.append(label)
            else:
                raise ValueError(f"accepted {label}")
        records.append(dict(function=name, start=start, end=end, fde=fdes[start],
                            file_offset=start+delta, caller=caller-1,
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target_body_sha256=digest(target), relocations=fields,
                            linked_operands=[hex(d) for d in DESTS], rejected=rejected,
                            **result))
        bodies.extend(code)
    parent_target = image[PARENT[0]+delta:PARENT[1]+delta]
    require(parent_code != parent_target, "parent gap changed")
    paths = [PROBE] + [f"src/clearinghouse/src/{m}.rs" for m in MODULES]
    return bodies, dict(work_item=HERE.name, target=NODE, target_sha256=SHA,
                        compiler=version, build=BUILD, locations=LOCATIONS,
                        sources={p: digest((ROOT / p).read_bytes()) for p in paths},
                        records=records,
                        uncredited_parent=dict(start=PARENT[0], end=PARENT[1],
                                               target_bytes=len(parent_target),
                                               source_bytes=len(parent_code),
                                               source_body_sha256=digest(parent_code),
                                               target_body_sha256=digest(parent_target)))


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
    p = doc["uncredited_parent"]
    print(hex(p["start"]), "unmatched:", p["source_bytes"], "source bytes for", p["target_bytes"])
