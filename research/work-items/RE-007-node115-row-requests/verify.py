"""Static RE-007 comparison of the #115 row request folds and collectors."""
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
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = f"research/work-items/{HERE.name}"
PROBE = PACKET + "/probe.rs"
SOURCES = [PROBE, PACKET + "/allocator/Cargo.toml", PACKET + "/allocator/Cargo.lock",
           PACKET + "/allocator/src/lib.rs", "src/clearinghouse/src/row_requests.rs",
           "src/clearinghouse/src/asset_mark.rs", "src/clearinghouse/src/oracle_notional.rs"]
FLAGS = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Csave-temps"]
LIBRARY = ["--crate-type=rlib", "-Crelocation-model=pic", "-Cembed-bitcode=yes"]
DRIVER = "fn main() {\n    probe::retain()\n}\n"
# One source, two codegen unit groupings.
BUILDS = {"one owner": ["-Ccodegen-units=2"],
          "both owners": ["-Ccodegen-units=16", "--cfg", "both"]}

FREE, MALLOC, MEMCPY = 0x64df4a0, 0x64df480, 0x64df508
ALLOC_ERROR, IN_CLEANUP, RESUME = 0x64df498, 0x64df4c0, 0x63f0a50
SLOTS = {FREE: 0x635de30, MALLOC: 0x6355830, ALLOC_ERROR: 0x141e264, IN_CLEANUP: 0x1680cab}
LOCATION = ("l1/src/clearinghouse/cl_trait.rs", 720, 28)
LOCATIONS = [0x643b1d0, 0x64bc7d0]
FOLD = [(327, 2, None), (342, 4, "5guard7guarded17h"), (376, 9, "memcpy"),
        (445, 9, "_rjem_sdallocx"), (511, 9, "_rjem_sdallocx"), (519, 4, "_Unwind_Resume")]
COLLECT = [(44, 9, "7raw_vec12handle_error"), (81, 9, "_rjem_malloc"),
           (198, 4, "IntoIter$LT$T$C$A$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$4fold"),
           (254, 4, "drop_in_place$LT$alloc..vec..Vec$LT$probe..row_requests..Outcome"),
           (262, 9, "9panicking16panic_in_cleanup"), (282, 4, "_Unwind_Resume"),
           (297, 9, "_rjem_sdallocx"), (305, 4, "_Unwind_Resume")]


def fold(location, guard):
    return [location, guard, MEMCPY, FREE, FREE, RESUME]


def collect(folded):
    return [ALLOC_ERROR, MALLOC, folded, 0x5b11db0, IN_CLEANUP, RESUME, FREE, RESUME]


# Function, build, start, end, direct call site, operand table, destinations.
WINDOWS = [
    ("IntoIter::fold", "one owner", 0x2705070, 0x270527b, 0x231ae48, FOLD,
     fold(0x643b1d0, 0x2c3c2b0)),
    ("IntoIter::fold", "both owners", 0x5866890, 0x5866a9b, 0x5b30b95, FOLD,
     fold(0x64bc7d0, 0x558fe10)),
    ("IntoIter::fold", "both owners", 0x5866aa0, 0x5866cab, 0x5b2f475, FOLD,
     fold(0x64bc7d0, 0x558ee20)),
    ("Vec::from_iter", "both owners", 0x5b30ad0, 0x5b30c05, 0x54bb7b8, COLLECT,
     collect(0x5866890)),
    ("Vec::from_iter", "both owners", 0x5b2f3b0, 0x5b2f4e5, 0x54aef48, COLLECT,
     collect(0x5866aa0)),
]
NAMES = {"IntoIter::fold": COLLECT[2][2], "Vec::from_iter": "$GT$9from_iter17h"}


def section(data, s):
    return data[s["offset"]:s["offset"] + s["size"]]


def relocations(data):
    return struct.iter_unpack("<QQq", data)


def run(command, **extra):
    subprocess.run(command, cwd=ROOT, check=True, stderr=subprocess.DEVNULL,
                   env={**os.environ, **extra})


def functions(directory):
    """Named function bodies and operands of the objects left after ThinLTO."""
    result = {}
    for path in sorted(directory.glob("driver.probe*.rcgu.o")):
        data = path.read_bytes()
        rows = sections(data)
        secs = {i: section(data, s) for i, s in enumerate(rows)}
        index = {s["name"]: i for i, s in enumerate(rows)}
        symbols = subprocess.check_output(["readelf", "-Ws", path], text=True)
        names = {int(line.split()[0][:-1]): line.split() for line in symbols.splitlines()
                 if line.lstrip()[:1].isdigit()}
        for sym in names.values():
            for function, part in NAMES.items():
                if sym[3] != "FUNC" or not sym[6].isdigit() or part not in sym[-1]:
                    continue
                number = int(sym[6])
                code = secs[number]
                require(int(sym[1], 16) == 0 and int(sym[2]) == len(code), "source symbol extent")
                fde, = [off for off, info, a in relocations(secs[index[".rela.eh_frame"]])
                        if names[info >> 32][6] == sym[6] and a == 0 and info & 0xffffffff == 2]
                require(struct.unpack_from("<I", secs[index[".eh_frame"]], fde + 4)[0] == len(code),
                        "source FDE extent")
                raw = list(relocations(secs[index[".rela" + rows[number]["name"]]]))
                result.setdefault(function, []).append(
                    (code, [(off, info & 0xffffffff, names[info >> 32][-1], a)
                            for off, info, a in raw]))
    return result


def build(directory):
    target = Path(directory) / "allocator"
    run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path",
         PACKET + "/allocator/Cargo.toml", "--target-dir", target],
        RUSTFLAGS="-Cembed-bitcode=yes")
    deps = target / "release/deps"
    allocator, = deps.glob("libtikv_jemallocator-*.rlib")
    result = {}
    for name, units in BUILDS.items():
        out = Path(directory) / name.replace(" ", "-")
        out.mkdir()
        (out / "driver.rs").write_text(DRIVER)
        common = ["rustc", "+1.95.0", *FLAGS, *units, "--out-dir", out,
                  f"-Ldependency={deps}", f"-Ldependency={out}"]
        run([*common, *LIBRARY, "--extern", f"tikv_jemallocator={allocator}", PROBE])
        run([*common, "-Clto=thin", "--extern", f"probe={out}/libprobe.rlib", out / "driver.rs"])
        result[name] = functions(out)
    return result


def check(code, target, fields, table, start, dests):
    require(fields == [dict(offset=o, kind=k, width=4, addend=-4) for o, k, _ in table],
            "relocation inventory")
    result = compare(code, target, fields)
    require(result["relocation_qualified"], "instruction mismatch")
    for (off, _, _), dest in zip(table, dests, strict=True):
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
    raw = list(relocations(section(image, secs[".rela.dyn"])))
    dyn = {addr: value for addr, kind, value in raw if kind == 8}
    require(all(dyn[slot] == value for slot, value in SLOTS.items()), "target slots")
    require([kind & 0xffffffff for addr, kind, _ in raw if addr == MEMCPY] == [6], "memcpy slot")
    ro, data = [secs[n]["offset"] - secs[n]["address"] for n in (".rodata", ".data.rel.ro")]
    for va in LOCATIONS:
        length, line, col = struct.unpack_from("<QII", image, va + data + 8)
        require((image[dyn[va]+ro:dyn[va]+ro+length].decode(), line, col) == LOCATION,
                "target Location")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require(version.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in version
            and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        built, again = build(a), build(b)
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    bodies, records = bytearray(), []
    for function, name, start, end, call, table, dests in WINDOWS:
        require(fdes[start]["end"] == end, "target FDE")
        require(image[call+delta] == 0xe8 and call + 5
                + struct.unpack_from("<i", image, call+delta+1)[0] == start, "caller")
        # Every owner's instantiation must give the same body.
        instances = built[name][function]
        require(len(instances) == (1 if name == "one owner" else 2), "source instantiations")
        code, operands = instances[0]
        for other, theirs in instances + again[name][function]:
            require(other == code and [x[:2] for x in theirs] == [x[:2] for x in operands],
                    "instantiation or rebuild drift")
            for (_, _, symbol, _), (off, _, part) in zip(theirs, table, strict=True):
                require(part is None or part in symbol, f"source operand at {off}")
        fields = [dict(offset=o, kind=k, width=4, addend=a) for o, k, _, a in operands]
        target = image[start+delta:end+delta]
        result = check(code, target, fields, table, start, dests)
        grouped = [c for other, f in built.items() if other != name
                   for c, _ in f.get(function, [])]
        rejected = []
        controls = [("short source", code[:-1], target, fields),
                    ("instruction", flip(code, 0), target, fields),
                    ("missing relocation", code, target, fields[1:])]
        controls += [(f"operand at {o}", code, flip(target, o), fields) for o, _, _ in table]
        controls += [("other unit grouping", c, target, fields) for c in grouped]
        for label, src, dst, rel in controls:
            try:
                check(src, dst, rel, table, start, dests)
            except ValueError:
                rejected.append(label)
            else:
                raise ValueError(f"accepted {label}")
        records.append(dict(function=function, build=name, start=start, end=end, fde=fdes[start],
                            file_offset=start+delta, caller=call, source_offset=len(bodies),
                            source_body_sha256=digest(code), target_body_sha256=digest(target),
                            relocations=fields, linked_operands=[hex(d) for d in dests],
                            rejected=rejected, **result))
        bodies.extend(code)
    return bodies, dict(work_item=HERE.name, target=NODE, target_sha256=SHA, compiler=version,
                        flags=FLAGS, library=LIBRARY, driver=[DRIVER, "-Clto=thin"],
                        builds=BUILDS, location=LOCATION,
                        sources={p: digest((ROOT / p).read_bytes()) for p in SOURCES},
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
        print(hex(r["start"]), r["function"], r["bytes"], "bytes,", r["raw_equal_bytes"],
              "raw equal,", r["equal_non_relocation_bytes"], "equal outside relocations,",
              len(r["rejected"]), "controls rejected")
