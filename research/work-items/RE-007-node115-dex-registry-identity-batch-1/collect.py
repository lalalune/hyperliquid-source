"""Reproduce the two #115 registry collectors, including distinct unwind paths."""
from verify import HERE, ROOT, SHA, bp, digest, elf
from pathlib import Path
import json
import struct
import subprocess
import sys
import tempfile

NARROW = 0x231AB80
REDUCE, DROP = 0x2319D50, 0x2311360
SMALL, WIDE = 0x2CF9FD0, 0x2CFA1E0
REFS = {
    REDUCE: [0x64DF9F8, 0x64DF4A0, 0x2311360] * 2,
    DROP: [0x64DF4A0] * 4,
    SMALL: [0x648B978, 0x64E4EA8, 0x2375E90, 0x231AB80, 0x23B3ED0, 0x24D8C60,
            0x26D25E0, 0x64E7FA8, 0x2DDDDC0, 0x63F0A50, 0x64DF4C0, 0x2DD8BC0, 0x63F0A50],
    WIDE: [0x648B978, 0x64E4EA8, 0x237EB90, 0x2319D50, 0x23B71A0, 0x24D1B80,
           0x26D1AF0, 0x64E7FB0, 0x2DDF240, 0x63F0A50, 0x2DE4610, 0x63F0A50, 0x64DF4C0],
}
COMMON = [(38, 2), (49, 9), (205, 4), (240, 4), (307, 4), (360, 4),
          (441, 4), (457, 9), (475, 4), (483, 4)]
FIELDS = {REDUCE: [(133, 9), (275, 9), (287, 4), (439, 9), (589, 9), (598, 4)],
          DROP: [(28, 9), (49, 9), (73, 9), (143, 9)],
          SMALL: COMMON + [(489, 9), (502, 4), (510, 4)],
          WIDE: COMMON + [(496, 4), (504, 4), (510, 9)]}
LENGTHS = {SMALL: 514, WIDE: 514, REDUCE: 648, DROP: 157}
SLOTS = {0x64DF4A0: 0x635DE30, 0x64E7FA8: 0x4F3B300, 0x64E7FB0: 0x4F36980,
         0x64E4EA8: 0x4524E40, 0x64DF4C0: 0x1680CAB}


def build(root, test=False):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", "src/dex-registry/Cargo.toml", "--target-dir", root],
                   cwd=ROOT, check=True)
    results = {}
    for start, cfg in [(SMALL, "small"), (WIDE, "wide")]:
        out = root / cfg
        out.mkdir()
        cmd = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
               "-C", "relocation-model=pie", "--cfg", cfg, "--out-dir", out]
        subprocess.run(cmd + ["--crate-type=rlib", "large.rs"], cwd=HERE, check=True)
        cmd += ["-C", "codegen-units=4", "-C", "llvm-args=-disable-branch-fold",
                "--extern", f"dex_registry={root}/release/libdex_registry.rlib",
                "-L", f"dependency={root}/release/deps", "--extern", f"report={out}/liblarge.rlib"]
        subprocess.run(cmd + ["--emit=obj", "row.rs"], cwd=HERE, check=True)
        results[start], = [(name, *body) for obj in sorted(out.glob("row.*.o"))
                           for name, body in elf.extract_compiled_functions(obj.read_bytes()).items()
                           if "3row4read17h" in name]
        if test:
            subprocess.run(cmd + ["--test", "row.rs"], cwd=HERE, check=True)
            subprocess.run([out/"row"], check=True)
    # Reuse the pinned allocator dependency from the HIP-3 stage proof.
    stage = HERE.parent / "RE-007-node115-dex-registry-identity-batch-2"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "-j4", "--target-dir", root / "stage"], cwd=stage, check=True)
    deps = root / "stage/release/deps"
    allocator, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
    for start, units, tag in [(REDUCE, 4, "8dedup_by17h"), (DROP, 1, "drop_in_place")]:
        out = root / f"reduce{units}"
        out.mkdir()
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
                        "-C", "relocation-model=pie", "-C", f"codegen-units={units}",
                        "--extern", f"dex_registry={root}/release/libdex_registry.rlib",
                        "-L", f"dependency={root}/release/deps",
                        "--extern", f"tikv_jemallocator={allocator}", "-L", f"dependency={deps}",
                        "--out-dir", out, "--emit=obj", "reduce.rs"], cwd=HERE, check=True)
        (obj, name, body), = [(obj, name, body) for obj in sorted(out.glob("*.o"))
                           for name, body in elf.extract_compiled_functions(obj.read_bytes()).items()
                           if tag in name and len(body[0]) == LENGTHS[start]]
        results[start] = (name, *body)
        raw = subprocess.check_output(["readelf", "-rW", obj], text=True)
        section = raw.split("'.rela.text." + name + "'", 1)[1].split("\n\n", 1)[0]
        names = [line.split()[4] for line in section.splitlines() if "R_X86_64_" in line]
        if start == REDUCE:
            results[NARROW], = [(n, *v) for obj in sorted(out.glob("*.o"))
                                for n, v in elf.extract_compiled_functions(obj.read_bytes()).items()
                                if tag in n and n != name]
            bp.require("drop_in_place" in names[2] and "Annotation" in names[2], "drop type")
            expected = ["bcmp", "_rjem_sdallocx", names[2]] * 2
        else:
            bp.require("Annotation" in name, "wrong drop type")
            expected = ["_rjem_sdallocx"] * 4
        bp.require(names == expected, "wrong reduction relocations")
    return results


def compare(start, end, source, target, rels):
    bp.require(end == start + LENGTHS[start] and len(source) == len(target) == LENGTHS[start], "extent")
    bp.require(rels == [dict(offset=i, width=4, type=t, addend=-4) for i, t in FIELDS[start]],
               "relocation fields")
    refs = [start + i + 4 + struct.unpack_from("<i", target, i)[0] for i, _ in FIELDS[start]]
    bp.require(refs == REFS[start], f"destinations {list(map(hex, refs))}")
    stats = bp.compare(source, target, rels)
    bp.require(stats["relocation_qualified"], f"unmasked differences {stats}")
    return stats


def main():
    image = elf.BINARY_PATH.read_bytes()
    bp.require(digest(image) == SHA, "wrong #115 image")
    fdes = elf.load_fde_map()
    sections = {s["name"]: s for s in bp.sections(image)}
    text = sections[".text"]
    dyn = sections[".rela.dyn"]
    data = image[dyn["offset"]:dyn["offset"] + dyn["size"]]
    bp.require({a: b for a, t, b in struct.iter_unpack("<QQq", data) if t == 8 and a in SLOTS}
               == SLOTS, "wrong relative slots")
    bp.require((0x64DF9F8, (11 << 32) + 6, 0) in struct.iter_unpack("<QQq", data),
               "bcmp import slot")
    dynsym = sections[".dynsym"]["offset"]
    name_off, = struct.unpack_from("<I", image, dynsym + 11 * 24)
    bp.require(image.startswith(b"bcmp\0", sections[".dynstr"]["offset"] + name_off), "bcmp name")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "one", test=True)
        bp.require(first == build(Path(tmp) / "two"), "unstable symbols, bytes or relocations")
    bodies, rows = bytearray(), []
    rejected = 0
    for start in LENGTHS:
        refs = REFS[start]
        end = fdes[start]
        symbol, source, rels = first[start]
        off = text["offset"] + start - text["address"]
        target = image[off:off + LENGTHS[start]]
        stats = compare(start, end, source, target, rels)
        for index in [None, 0, min(473, len(target) - 1), *(i for i, _ in FIELDS[start])]:
            damaged = bytearray(target)
            if index is not None:
                damaged[index] ^= 1
            try:
                compare(start, end + (index is None), source, damaged, rels)
            except ValueError:
                rejected += 1
                continue
            raise ValueError("missed corruption")
        rows.append(dict(start=start, end=end, va=hex(start), file_offset=off,
                         symbol=symbol, source_offset=len(bodies), source_body_sha256=digest(source),
                         target_body_sha256=digest(target), relocations=rels,
                         destinations=list(map(hex, refs)), **stats))
        bodies.extend(source)
    # Preserve the other specialization in full. An unequal extent has
    # no byte alignment and therefore cannot borrow the wide row's mask.
    name, source, rels = first[NARROW]
    end = fdes[NARROW]
    off = text["offset"] + NARROW - text["address"]
    target = image[off:off + end - NARROW]
    bp.require(len(source) == 491 and len(target) == 498, "narrow extent")
    gap = dict(start=NARROW, end=end, va=hex(NARROW), file_offset=off, symbol=name,
               source_offset=len(bodies), source_length=len(source), source_body_sha256=digest(source),
               target_body_sha256=digest(target), object_relocations=rels)
    bodies.extend(source)
    result = dict(work_item=HERE.name, target_sha256=SHA, records=rows,
                  unmatched_extent=gap, totals=bp.summarize(rows))
    for path, data in [(HERE/"collect.json", (json.dumps(result, indent=2)+"\n").encode()),
                       (HERE/"collect.bin", bodies)]:
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        else:
            bp.require(path.read_bytes() == data, "stale " + path.name)
    print(HERE.name, SHA, result["totals"], rejected, "controls rejected, one unequal extent (491 vs 498)")


if __name__ == "__main__":
    main()
