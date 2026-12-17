"""Rebuild the HIP-3 projections and compare seventeen complete node #115 FDEs."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-001-i3920-hip3-check-and-subdeployers"))
import rebuild as elf
import byte_progress as bp

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# ELF virtual addresses. The first pair of references in limit point to
# overlapping 16-byte chunks of the same 26-byte key.
SPEC = {
    0x2CE6F90: ("field", 197, [0x2D562F0, 0x231E050, 0x231E050]),
    0x44F8ED0: ("field", 197, [0x3C6F250, 0x43BD910, 0x43BD910]),
    0x56746C0: ("field", 197, [0x4DA9790, 0x5963A10, 0x5963A10]),
    0x2CEA920: ("limit", 252, [0x60D380, 0x60D376, 0x25E9F10, 0x231E050, 0x231E050]),
    0x44FBF10: ("limit", 252, [0x7D29C4, 0x7D29BA, 0x3D51450, 0x43BD910, 0x43BD910]),
    0x2CE96A0: ("asset", 415, [0x2202220, 0x231E050, 0x231E050]),
    0x44F7950: ("asset", 415, [0x4151980, 0x43BD910, 0x43BD910]),
    0x5676D60: ("asset", 415, [0x52C5A70, 0x5963A10, 0x5963A10]),
}


# Three copies in dex-registry-stage-writers-115/stage-roles.tsv.
for header, integer, addresses, variant, finish, reserve, tuple_va, element in [
    (0x25E7C10, 0x25E9F10, 0x2228BA0, 0x2BC7610, 0x22999E0, 0x231E050, 0x2299050, 0x22927F0),
    (0x3D50540, 0x3D51450, 0x4152580, 0x44A3DA0, 0x41D4150, 0x43BD910, 0x41D3D00, 0x41C2C30),
    (0x57CEE80, 0x57CFD20, 0x52808C0, 0x54A20A0, 0x5325140, 0x5963A10, 0x53207F0, 0x5312380),
]:
    SPEC[tuple_va] = ("tuple", 287, [header, integer, 0x64DF4A0, addresses])
    SPEC[element] = ("element", 453, [header, variant, tuple_va, finish, 0x64DF4A0,
                                       reserve, 0x64DF4A0, 0x63F0A50])


SPEC.update({
    0x469E170: ("subdep_contains", 354, [0x35BF6C0, 0x4552D70, 0x64DFB50]),
    0x35BF6C0: ("search_tree", 368, []),
    0x4552D70: ("binary_search_by", 793, []),
})


def build_members(cmd, out):
    # Keep both helper symbols outlined and bind their names to the actual
    # relocation rows. The set's other search_tree instantiation is 243 bytes.
    subprocess.run(cmd + ["-C", "llvm-args=-simplifycfg-branch-fold-threshold=1",
                          "member.rs", "--emit=obj", "--out-dir", out], cwd=HERE, check=True)
    symbols = {}
    objects = {}
    for obj in out.glob("member.*.o"):
        for symbol, body in elf.extract_compiled_functions(obj.read_bytes()).items():
            for name in ("subdep_contains", "search_tree", "binary_search_by"):
                if f"{len(name)}{name}17h" in symbol and (name != "search_tree" or len(body[0]) == 368):
                    bp.require(name not in symbols, "ambiguous membership symbol")
                    symbols[name] = (symbol, *body)
                    objects[name] = obj
    caller = "subdep_contains"
    sections = subprocess.check_output(["readelf", "-rW", objects[caller]], text=True)
    section = sections.split("'.rela.text." + symbols[caller][0] + "'", 1)[1].split("\n\n", 1)[0]
    names = [line.split()[4] for line in section.splitlines() if "R_X86_64_" in line]
    bp.require(names == [symbols["search_tree"][0], symbols["binary_search_by"][0], "memcmp"],
               "wrong membership call targets")
    return symbols


def build_stages(out):
    found = {}
    cmd = ["--offline", "--locked", "--release", "--target-dir", out, "-j4"]
    subprocess.run(["cargo", "+1.95.0", "test", *cmd], cwd=HERE, check=True)
    subprocess.run(["cargo", "+1.95.0", "rustc", *cmd, "--", "-C", "codegen-units=16",
                    "-C", "save-temps", "-C", "relocation-model=pie"], cwd=HERE, check=True)
    for obj in out.glob("release/deps/stage-*.stage.*rcgu.o"):
        for symbol, body in elf.extract_compiled_functions(obj.read_bytes()).items():
            for name in ("tuple", "element"):
                if f"{len(name)}{name}17h" in symbol:
                    bp.require(name not in found, "ambiguous stage")
                    found[name] = (symbol, *body)
    bp.require(len(found) == 2, "missing stage")
    return found


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", "src/dex-registry/Cargo.toml", "--target-dir", out],
                   cwd=ROOT, check=True)
    cmd = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
           "-C", "relocation-model=pie", "-C", "codegen-units=16",
           "--extern", f"dex_registry={out}/release/libdex_registry.rlib",
           "-L", f"dependency={out}/release/deps"]
    found = {}
    for unit, names in [("field", ("field", "limit")), ("caps", ("asset",))]:
        rustc = cmd + [unit + ".rs"]
        subprocess.run(rustc + ["--emit=obj", "--out-dir", out], cwd=HERE, check=True)
        subprocess.run(rustc + ["--test", "-o", out / "tests"], cwd=HERE, check=True)
        subprocess.run([out / "tests"], check=True)
        for obj in out.glob(unit + "*.o"):
            for symbol, body in elf.extract_compiled_functions(obj.read_bytes()).items():
                for name in names:
                    if f"{len(unit)}{unit}{len(name)}{name}17h" in symbol:
                        bp.require(name not in found, "ambiguous symbol")
                        found[name] = (symbol, *body)
    found.update(build_members(cmd, out))
    found.update(build_stages(out / "stages"))
    return found


def compare(start, end, source, target, rels):
    name, size, refs = SPEC[start]
    bp.require(end == start + size and len(source) == len(target) == size, "extent")
    expected = [(4, -4)] * 3
    if name == "subdep_contains":
        expected = [(4, -4), (4, -4), (9, -4)]
    if name in ("search_tree", "binary_search_by"):
        expected = []
    if name == "limit":
        expected = [(2, 6), (2, -4)] + expected
    if name == "tuple":
        expected = [(k, -4) for k in (4, 4, 9, 4)]
    if name == "element":
        expected = [(k, -4) for k in (4, 4, 4, 4, 9, 4, 9, 4)]
    bp.require([(r["type"], r["addend"]) for r in rels] == expected, "relocation kinds")
    resolved = [start + i + 4 + struct.unpack_from("<i", target, i)[0]
                for i in (r["offset"] for r in rels)]
    bp.require(resolved == refs, "wrong call/data destination")
    stats = bp.compare(source, target, rels)
    bp.require(stats["relocation_qualified"], "unmasked difference")
    return stats


def main():
    image = elf.BINARY_PATH.read_bytes()
    bp.require(digest(image) == SHA, "wrong #115 image")
    imports = subprocess.check_output(["readelf", "-rW", elf.BINARY_PATH], text=True)
    slot, = [line.split() for line in imports.splitlines() if line.startswith("00000000064dfb50 ")]
    bp.require(slot[2] == "R_X86_64_GLOB_DAT" and slot[4] == "memcmp@GLIBC_2.2.5", "memcmp slot")
    fdes = elf.load_fde_map()
    text, = [s for s in bp.sections(image) if s["name"] == ".text"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        first = build(Path(tmp) / "one")
        bp.require(first == build(Path(tmp) / "two"), "unstable symbols, bytes or relocations")
    bodies, rows = bytearray(), []
    for start, (name, size, refs) in SPEC.items():
        end = fdes[start]
        symbol, source, rels = first[name]
        off = text["offset"] + start - text["address"]
        target = image[off:off + size]
        if name == "limit":
            bp.require(image[refs[1]:refs[1]+26] == b"max_n_users_with_positions", "key")
        stats = compare(start, end, source, target, rels)
        for bad_end, index in [(end+1, None), (end, 0), *((end, r["offset"]) for r in rels)]:
            damaged = bytearray(target)
            if index is not None:
                damaged[index] ^= 1
            try:
                compare(start, bad_end, source, damaged, rels)
            except ValueError:
                continue
            raise ValueError("missed corruption")
        rows.append(dict(start=start, end=end, va=hex(start), file_offset=off,
                         symbol=symbol, source_offset=len(bodies), source_body_sha256=digest(source),
                         target_body_sha256=digest(target), relocations=rels,
                         destinations=list(map(hex, refs)), **stats))
        bodies.extend(source)
    result = dict(work_item=HERE.name, target_sha256=SHA, records=rows, totals=bp.summarize(rows))
    for path, data in [(HERE/"records.json", (json.dumps(result, indent=2)+"\n").encode()),
                       (HERE/"bodies.bin", bodies)]:
        if sys.argv[1:] == ["--write"]:
            path.write_bytes(data)
        else:
            bp.require(path.read_bytes() == data, "stale " + path.name)
    print(HERE.name, SHA, result["totals"], sum(2 + len(row["relocations"]) for row in rows), "controls rejected")


if __name__ == "__main__":
    main()
