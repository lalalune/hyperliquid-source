"""Static RE-007 comparison of the three #115 lazy oracle mark inserts."""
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
BUILD = ["rustc", "+1.95.0", "--crate-type=lib", "--edition=2024", "-C", "opt-level=3",
         "-C", "overflow-checks=on", "-C", "codegen-units=1", "--emit=obj", PROBE]
SOURCES = [PROBE, "src/clearinghouse/src/asset_mark.rs", "src/clearinghouse/src/oracle_notional.rs",
           "src/node115-base/src/l1_map.rs"]
MESSAGES = {0x5ee15f: b"Out of bounds access", 0x9171a2: b"Out of bounds access",
            0x7d3212: b"called `Result::unwrap()` on an `Err` value"}
LOCATIONS = {0x642faf0: ("base/src/l1_map/entry.rs", 64, 17),
             0x649cc08: ("base/src/l1_map/entry.rs", 64, 17),
             0x642f7a0: ("l1/src/clearinghouse/oracle/oracle.rs", 433, 18),
             0x649c438: ("l1/src/clearinghouse/oracle/oracle.rs", 433, 18),
             0x648b990: ("l1/src/dex_registry/clearinghouses.rs", 11, 29)}
DROP, VTABLE, RESUME = 0x44e0810, 0x648c5f8, 0x63f0a50
# GOT slot: symbol the source names there, resolved target function.
PANICS = {0x64df770: "option13expect_failed", 0x64df6a0: "result13unwrap_failed",
          0x64df620: "panicking18panic_bounds_check", 0x64df4c0: "panicking16panic_in_cleanup"}
OFFSETS = [142, 264, 305, 381, 388, 399, 413, 420, 427, 443, 452, 458, 471, 479, 485]


def destinations(tree, ring, text, entry, row):
    return [DROP, tree, ring, text, entry, 0x64df770, 0x7d3212, VTABLE, 0x648b990, 0x64df6a0,
            row, 0x64df620, DROP, RESUME, 0x64df4c0]


NAMES = ["drop_in_place$LT$probe..asset_mark..Error$GT$", "VacantEntry$LT$K$C$V$C$A$GT$12insert_entry",
         "VecDeque$LT$T$C$A$GT$10insert_mut", ".rodata.", ".data.rel.ro.", PANICS[0x64df770],
         ".rodata.", ".data.rel.ro.", ".data.rel.ro.", PANICS[0x64df6a0], ".data.rel.ro.",
         PANICS[0x64df620], "drop_in_place$LT$probe..asset_mark..Error$GT$", "_Unwind_Resume",
         PANICS[0x64df4c0]]
KINDS = [4, 4, 4, 2, 2, 9, 2, 2, 2, 9, 2, 9, 4, 4, 9]
# Start, owner words before the dex vector, call sites, linked destinations.
FIRST = destinations(0x26da1d0, 0x24ba2b0, 0x5ee15f, 0x642faf0, 0x642f7a0)
SECOND = destinations(0x51f4990, 0x57eddb0, 0x9171a2, 0x649cc08, 0x649c438)
SIZE = 489
WINDOWS = [(0x2422fe0, 248, (0x2d3359b, 0x2d339cd), FIRST),
           (0x4da3d30, 248, (0x5a18f2b, 0x5a1935d), SECOND),
           (0x4da45a0, 614, (0x5a19bdb, 0x5a1a00d), SECOND)]


def section(data, s):
    return data[s["offset"]:s["offset"] + s["size"]]


def relocations(data):
    return struct.iter_unpack("<QQq", data)


def build():
    """Code and relocations of both instantiations, by owner prefix."""
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([*BUILD, "--out-dir", tmp], cwd=ROOT, check=True)
        path, = Path(tmp).glob("*.o")
        data = path.read_bytes()
        symbols = subprocess.check_output(["readelf", "-Ws", path], text=True)
    rows = sections(data)
    secs = {s["name"]: section(data, s) for s in rows}
    names = {int(line.split()[0][:-1]): line.split() for line in symbols.splitlines()
             if line.lstrip()[:1].isdigit()}
    result = {}
    for name in secs:
        if not (name.startswith(".text.") and "Entry$LT$K$C$V$GT$14or_insert_with17h" in name):
            continue
        symbol, code = name[6:], secs[name]
        sym, = [v for v in names.values() if v[-1] == symbol]
        require(sym[3] == "FUNC" and int(sym[1], 16) == 0 and int(sym[2]) == len(code),
                "source symbol extent")
        pc, = [off for off, info, a in relocations(secs[".rela.eh_frame"])
               if names[info >> 32][-1] == name and a == 0 and info & 0xffffffff == 2]
        require(struct.unpack_from("<I", secs[".eh_frame"], pc + 4)[0] == len(code),
                "source FDE extent")
        raw = list(relocations(secs[".rela" + name]))
        fields = [dict(offset=off, kind=info & 0xffffffff, width=4, addend=a)
                  for off, info, a in raw]
        for (off, info, a), part in zip(raw, NAMES, strict=True):
            require(part in names[info >> 32][-1], f"source operand at {off}")
        for i, text in ((3, b"Out of bounds access"), (6, MESSAGES[0x7d3212])):
            require(secs[names[raw[i][1] >> 32][-1]] == text, "source message")
        prefix, = [n for n in (248, 614) if struct.pack("<I", n*8 + 16) in code]
        result[prefix] = code, fields
    require(result.keys() == {248, 614}, "source instantiations")
    return result


def check(code, target, fields, start, dests):
    require(fields == [dict(offset=o, kind=k, width=4, addend=-4)
                       for o, k in zip(OFFSETS, KINDS, strict=True)], "relocation inventory")
    result = compare(code, target, fields)
    require(result["relocation_qualified"], "instruction mismatch")
    for off, dest in zip(OFFSETS, dests, strict=True):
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
    ro, data = [secs[n]["offset"] - secs[n]["address"] for n in (".rodata", ".data.rel.ro")]
    for va, text in MESSAGES.items():
        require(image[va+ro:va+ro+len(text)] == text, "target message")
    for va, where in LOCATIONS.items():
        length, line, col = struct.unpack_from("<QII", image, va + data + 8)
        pos = dyn[va] + ro
        require((image[pos:pos+length].decode(), line, col) == where, "target Location")
    require(dyn[VTABLE] == DROP and struct.unpack_from("<QQ", image, VTABLE + data + 8)
            == (0x70, 16), "target error vtable")
    require(all(dyn[slot] in fdes for slot in PANICS) and {DROP, 0x26da1d0, 0x24ba2b0,
            0x51f4990, 0x57eddb0} <= fdes.keys(), "target helpers")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require(version.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in version
            and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    built = build()
    require(built == build(), "rebuild drift")
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    bodies, records = bytearray(), []
    for start, prefix, callers, dests in WINDOWS:
        require(fdes[start]["end"] == start + SIZE, "target FDE")
        for call in callers:
            require(image[call+delta] == 0xe8 and call + 5
                    + struct.unpack_from("<i", image, call+delta+1)[0] == start, "caller")
        code, fields = built[prefix]
        target = image[start+delta:start+delta+SIZE]
        result = check(code, target, fields, start, dests)
        rejected = []
        for label, src, dst, rel in [
            ("short source", code[:-1], target, fields),
            ("instruction", flip(code, 0), target, fields),
            ("other owner layout", built[862 - prefix][0], target, fields),
            ("tree insert call", code, flip(target, 264), fields),
            ("mark Location", code, flip(target, 452), fields),
            ("missing relocation", code, target, fields[1:]),
        ]:
            try:
                check(src, dst, rel, start, dests)
            except ValueError:
                rejected.append(label)
            else:
                raise ValueError(f"accepted {label}")
        records.append(dict(function=f"Entry::or_insert_with, dex vector at +{prefix*8:#x}",
                            start=start, end=start+SIZE, fde=fdes[start],
                            file_offset=start+delta, callers=list(callers),
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target_body_sha256=digest(target), relocations=fields,
                            linked_operands=[hex(d) for d in dests], rejected=rejected,
                            **result))
        bodies.extend(code)
    return bodies, dict(work_item=HERE.name, target=NODE, target_sha256=SHA,
                        compiler=version, build=BUILD, locations=LOCATIONS,
                        sources={p: digest((ROOT / p).read_bytes()) for p in SOURCES},
                        records=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    code, doc = measure()
    for name, content in [("source.hex", code.hex() + "\n"),
                          ("records.json", json.dumps(doc, indent=2) + "\n")]:
        if args.write:
            (HERE / name).write_text(content, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == content, f"{name} drift")
    print(HERE.name, SHA, "two identical builds")
    for r in doc["records"]:
        print(hex(r["start"]), r["bytes"], "bytes,", r["raw_equal_bytes"], "raw equal,",
              r["equal_non_relocation_bytes"], "equal outside relocations, rejected", r["rejected"])
