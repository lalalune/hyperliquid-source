"""Recompile the map entry lookups and the sorted collectors, and follow their calls."""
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

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["-C", "save-temps", "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"]
PC32, CALL, GOT = 2, 4, (9, 41, 42)
# Start: size and role of the functions this packet adds, by build.
ENTRY = {
    0x3ccc690: (1229, "find or place a signature entry"),
    0x3cd0480: (1229, "find or place a vote entry"),
    0x4532de0: (308, "release a slice of signature rows"),
    0x4531b70: (292, "release a slice of vote rows"),
    0x3da77d0: (292, "release a vector of signature rows"),
    0x3da3970: (308, "release a vector of vote rows"),
    0x4532890: (204, "release a signature row, slice copy"),
    0x4530f10: (204, "release a vote row, slice copy"),
    0x3d8bc80: (204, "release a signature row, vector copy"),
    0x3d8a730: (204, "release a vote row, vector copy"),
}
COLLECT = {
    0x387ee10: (469, "build a tree from signature rows"),
    0x388d4b0: (475, "build a tree from vote rows"),
    0x451e6e0: (423, "collect ordinary voters with signatures"),
    0x451d640: (423, "collect ordinary voters"),
}
# Row collectors of batch 21 and the vector releases they call. These are
# registered already, so the walk only passes through them.
VIA = {0x3dbbcd0, 0x3db4bb0, 0x3d8c900, 0x3d8b9d0}
# Features, functions, and the roots by symbol parts.
BUILDS = [
    ([], ENTRY, [("9small_map", "5entry17", 0x3ccc690), ("9small_map", "5entry17", 0x3cd0480)]),
    (["--features", "upstream"], COLLECT, [
        ("btree..map..BTreeMap", "9from_iter17", 0x387ee10), ("btree..map..BTreeMap", "9from_iter17", 0x388d4b0),
        ("btree..set..BTreeSet", "9from_iter17", 0x451e6e0), ("btree..set..BTreeSet", "9from_iter17", 0x451d640)]),
]
NEW = {**ENTRY, **COLLECT}
# Both set collectors are the same outside RELA fields, so either body fits.
FITS = {0x451e6e0: 2}
RESUME = 0x63f0a50
# GOT slots of the shared sort, and the functions they hold.
SORTS = {0x64e93a8: 0x36fb1b0, 0x64e9008: 0x36e48d0, 0x64e4e18: 0x36e3320}
IMPORTS = {"memcmp", "memmove", "memcpy"}
SLOTS = {"_rjem_sdallocx": 0x64df4a0, "_rjem_malloc": 0x64df480, "_rjem_rallocx": 0x64df580,
         "_rjem_realloc": 0x64df588, "_rjem_mallocx": 0x64df590, "7raw_vec12handle_error": 0x64df498,
         "16panic_in_cleanup": 0x64df4c0, "9panicking5panic": 0x64df730, "9panicking9panic_fmt": 0x64df6b8,
         "6option13unwrap_failed": 0x64df830, "18handle_alloc_error": 0x64df490}


def build(tmp, features):
    """Text bodies with relocations, data sections by symbol, and merged text symbols."""
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", tmp, "--lib", *features, "--", *FLAGS],
                   cwd=ROOT, check=True)
    bodies, data, merged = {}, {}, {}
    for path in sorted((tmp / "release/deps").glob("map_entry_probe.*.rcgu.o")):
        raw = path.read_bytes()
        secs = sections(raw)
        tables = {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in secs}
        symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
        strings = tables[".strtab"]

        def named(index):
            at, _, _, sec, _, _ = symbols[index]
            return strings[at:strings.index(b"\0", at)].decode() or secs[sec]["name"]

        def rela(section):
            return sorted((off, info & 0xffffffff, add, plain(named(info >> 32))) for off, info, add in
                          struct.iter_unpack("<QQq", tables.get(".rela" + section, b"")))

        for section, body in tables.items():
            if section.startswith(".text."):
                bodies.setdefault(plain(section), []).append((body, rela(section)))
            elif section.startswith((".rodata.", ".data.rel.ro.")):
                data[plain(section)] = (body, rela(section))
        for index, (_, _, _, sec, value, _) in enumerate(symbols):
            if 0 < sec < len(secs) and value == 0 and secs[sec]["name"].startswith(".text."):
                merged[plain(named(index))] = plain(secs[sec]["name"])
            if 0 < sec < len(secs) and value == 0 and secs[sec]["name"].startswith((".rodata.", ".data.rel.ro.")):
                data[plain(named(index))] = data[plain(secs[sec]["name"])]
    return bodies, data, merged


def plain(name):
    for prefix in (".text.unlikely.", ".text."):
        name = name.removeprefix(prefix)
    return name


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact digest")
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    secs = {s["name"]: s for s in sections(image)}

    def table(name):
        return image[secs[name]["offset"]:secs[name]["offset"] + secs[name]["size"]]

    def at(va, size):
        home, = [s for s in secs.values() if s["address"] and s["name"] != ".bss"
                 and s["address"] <= va and va + size <= s["address"] + s["size"]]
        start = home["offset"] + va - home["address"]
        return image[start:start + size]

    dynamic = {off: (info, add) for name in (".rela.dyn", ".rela.plt") if name in secs
               for off, info, add in struct.iter_unpack("<QQq", table(name))}
    dynsym = list(struct.iter_unpack("<IBBHQQ", table(".dynsym")))
    dynstr = table(".dynstr")

    def constant(name, va, data):
        """A panic text, or a source location: text, length, line, column."""
        body, rela = data[name]
        if not rela:
            require(at(va, len(body)) == body, "constant " + name)
            return
        (off, _, add, text), = rela
        require(off == 0 and add == 0 and len(body) == 24 and at(va + 8, 16) == body[8:], "location " + name)
        info, pointer = dynamic[va]
        path = data[text][0]
        require(info == 8 and at(pointer, len(path)).rstrip(b"\0") == path.rstrip(b"\0"), "location path " + name)

    def slot(symbol, va):
        info, add = dynamic[va]
        if symbol in IMPORTS:
            name = dynsym[info >> 32][0]
            require(dynstr[name:dynstr.index(b"\0", name)] == symbol.encode(), "import " + symbol)
            return symbol
        if "6stable14driftsort_main17" in symbol:
            require(SORTS[va] == add and info == 8 and add in bounds, "sort slot")
            return "driftsort_main"
        part, = [p for p in SLOTS if symbol.endswith(p)]
        require(SLOTS[part] == va and info == 8, "GOT slot " + part)
        return part

    def walk(symbol, start, new, build_output, paired):
        """Match one body and the new ones it calls. Other callees only give an address."""
        bodies, data, merged = build_output
        symbol = merged.get(symbol, symbol)
        # One compiled symbol stands for one target function throughout.
        require(paired.setdefault(symbol, start) == start, "identity " + symbol)
        if start not in new and start not in VIA:
            require(start in bounds or start == RESUME, "callee boundary")
            return {}
        size = bounds[start] - start
        target = at(start, size)
        for body, rela in bodies[symbol]:
            rows = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in rela]
            if len(body) == size and compare(body, target, rows)["equal_non_relocation_bytes"] == \
                    compare(body, target, rows)["non_relocation_bytes"]:
                break
        else:
            require(False, "no matching body for " + hex(start))
        found = {start: (body, target, rows)}
        for row, (off, kind, add, name) in zip(rows, rela):
            seen = start + off + 4 + struct.unpack_from("<i", target, off)[0]
            require(add == -4 and body[off:off + 4] == bytes(4), "RELA field")
            row["observed_destination"] = seen
            if kind == CALL:
                require(body[off - 1] in (0xe8, 0xe9), "call opcode")
                row["role"] = "call"
                found.update(walk(name, seen, new, build_output, paired))
            elif kind in GOT:
                row["role"] = slot(name, seen)
            else:
                require(kind == PC32, "relocation kind")
                row["role"] = "constant"
                constant(name, seen, data)
        return found

    (ROOT / "work").mkdir(exist_ok=True)
    matched = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for number, (features, new, roots) in enumerate(BUILDS):
            output = build(Path(tmp) / str(number), features)
            paired = {}
            for owner, method, start in roots:
                fits = []
                for symbol in sorted(output[0]):
                    if owner in symbol and method in symbol and symbol not in paired:
                        trial = dict(paired)
                        try:
                            fits.append((walk(symbol, start, new, output, trial), trial))
                        except (ValueError, KeyError):
                            continue
                require(len(fits) == FITS.get(start, 1), f"{len(fits)} bodies fit {start:#x}")
                matched.update(fits[0][0])
                paired = fits[0][1]
    require(set(matched) == set(NEW) | VIA, "walk coverage")

    objects, records = bytearray(), []
    for start, (size, name) in NEW.items():
        body, target, rows = matched[start]
        require(len(body) == size, "size " + hex(start))
        result = compare(body, target, rows)
        require(result["relocation_qualified"] and not result["raw_equal"], "comparison")
        for i in range(len(rows)):
            require(not compare(body, target, rows[:i] + rows[i + 1:])["relocation_qualified"],
                    "missing relocation undetected")
        masked = {r["offset"] + i for r in rows for i in range(4)}
        flips = sorted({i * (size - 1) // 31 for i in range(32)} - masked)
        for off in flips:
            bad = bytearray(body)
            bad[off] ^= 1
            require(not compare(bad, target, rows)["relocation_qualified"], "undetected flip")
        records.append(dict(name=name, start=start, end=start + size, source_offset=len(objects),
                            source_body_sha256=digest(body), target_sha256=digest(target), relocations=rows,
                            comparison=result, omissions_rejected=len(rows), flips_rejected=flips))
        objects.extend(body)

    report = dict(sha256=SHA, flags=FLAGS, rustc=subprocess.check_output(
        ["rustc", "+1.95.0", "--version"], text=True).strip(),
        records=records)
    for path, content in [(HERE / "bodies.bin", bytes(objects)),
                          (HERE / "records.json", (json.dumps(report, indent=1) + "\n").encode())]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["name"], f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA,",
              f"{c['raw_equal_bytes']}/{c['bytes']} raw, {r['omissions_rejected']} omissions and",
              f"{len(r['flips_rejected'])} flips rejected")
    print("total", sum(len(r["relocations"]) for r in records), "relocations,",
          sum(len(r["flips_rejected"]) for r in records), "flips,", len(objects), "bytes")


if __name__ == "__main__":
    main()
