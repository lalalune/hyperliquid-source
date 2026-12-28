"""Link all live bzip2 C sections from the seven upstream source units."""
import argparse
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
import runpy
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
BASE = runpy.run_path(str(ITEMS / "RE-002-node115-bzip2-block-decoder-link/rebuild.py"))
section, hits, require = BASE["section"], BASE["hits"], BASE["require"]
UNITS = ("bzlib", "compress", "blocksort", "huffman", "decompress", "crctable", "randtable")
START = 0x630c580
ENTRY = ("BZ2_bzCompressInit", "BZ2_bzCompress", "BZ2_bzCompressEnd",
         "BZ2_bzDecompressInit", "BZ2_bzDecompress", "BZ2_bzDecompressEnd")


def digest(data):
    return sha256(data).hexdigest()


def compile_units(args, tmp):
    require(digest(args.crate.read_bytes()) == BASE["CRATE"], "bzip2-sys crate digest")
    with tarfile.open(args.crate, "r:gz") as archive:
        for name in ["bzlib.h", "bzlib_private.h", *(unit + ".c" for unit in UNITS)]:
            (tmp / name).write_bytes(archive.extractfile(BASE["LIB"] + "/" + name).read())
    objects = {}
    for unit in UNITS:
        obj = tmp / (unit + ".o")
        subprocess.run([args.cc, "-O3", "-fPIC", "-ffunction-sections", "-fdata-sections",
                        "-DBZ_NO_STDIO", "-D_FILE_OFFSET_BITS=64", "-c", tmp / (unit + ".c"),
                        "-o", obj], check=True)
        objects[unit] = obj.read_bytes()
    return objects


def constant_placements(objects, ro):
    # Predict distinct linker merge pools by width. Optimize the combined span
    # using only the compiled fragments and .rodata, independently of .text.
    names = {}
    choices = {}
    for unit, obj in objects.items():
        for symbol, sec, offset in BASE["symbols"](obj):
            if not symbol.startswith(".LC") or sec not in (".rodata.cst8", ".rodata.cst16"):
                continue
            width = int(sec.removeprefix(".rodata.cst"))
            value = section(obj, sec)[1][offset:offset + width]
            names[unit, symbol] = value
            if value not in choices:
                choices[value] = hits(ro, value, width)
                require(choices[value], "absent merge fragment")
    # For each 8-byte pair, cover every 16-byte value on one side of it.
    shorts = [v for v in choices if len(v) == 8]
    require(len(shorts) == 2, "constant pool width")
    vectors = [v for v in choices if len(v) == 16]
    spans = []
    for pair in product(*(choices[v] for v in shorts)):
        lo, hi = min(pair), max(pair) + 8
        for before in (True, False):
            allowed = {v: [x for x in choices[v] if (x + 16 <= lo if before else x >= hi)]
                       for v in vectors}
            if not all(allowed.values()):
                continue
            if before:
                left, right = min(max(h) for h in allowed.values()), hi
            else:
                left, right = lo, max(min(h) for h in allowed.values()) + 16
            spans.append((right - left, left, right, pair, allowed))
    best = min(s[0] for s in spans)
    (_, left, right, pair, allowed), = (s for s in spans if s[0] == best)
    located = dict(zip(shorts, pair))
    for value, addresses in allowed.items():
        address, = [x for x in addresses if left <= x < right]
        located[value] = address
    return names, choices, located, (left, right)


def promote(args, tmp, names, objects):
    # Globalize and rename the object-local .LC names to distinguish units.
    paths = []
    for unit, blob in objects.items():
        src = tmp / (unit + ".o")
        opts = []
        for owner, symbol in names:
            if owner == unit:
                renamed = unit + symbol
                opts.extend(["--redefine-sym", symbol + "=" + renamed, "--globalize-symbol", renamed])
        dst = tmp / (unit + ".renamed.o")
        subprocess.run([args.objcopy, *opts, src, dst], check=True)
        renamed = dst.read_bytes()
        for sec in BASE["sections"](blob):
            if sec["name"].startswith(".text."):
                require(section(renamed, sec["name"]) == section(blob, sec["name"]), "objcopy changed code")
        paths.append(dst)
    return paths


def externals(node, objdump):
    plt = subprocess.check_output([objdump, "-d", "-j", ".plt", BASE["NODE"]], text=True)
    symbols = {}
    for name in ("malloc", "free", "memset", "memmove", "__stack_chk_fail"):
        address, = re.findall(r"^([0-9a-f]+) <" + name + r"@plt>:", plt, re.M)
        symbols[name] = int(address, 16)
    packet = ITEMS / "RE-002-node115-bzip2-sort-error-link"
    row, = [r for r in json.loads((packet / "linked-comparison.json").read_bytes())["records"]
            if r["symbol"] == "bz_internal_error"]
    off = row["offset"]
    error = (packet / "linked-code.bin").read_bytes()[off:off + 55]
    require(digest(error) == row["sha256"], "Rust callback identity")
    symbols["bz_internal_error"], = hits(section(node, ".text"), error, 16)
    return symbols


def link(lld, tmp, paths, fixed, incs, crc):
    script = tmp / "layout.ld"
    commands = [f"{symbol} = {address:#x};" for symbol, address in sorted(fixed.items())]
    commands.extend(["SECTIONS {",
                     f".tables {incs:#x} : {{ *(.rodata.incs) *(.rodata.BZ2_decompress) }}",
                     f".code {START:#x} : {{ *(.text.*) }}",
                     f".data {crc:#x} : {{ *(.data.BZ2_crc32Table) *(.data.BZ2_rNums) }}",
                     "/DISCARD/ : { *(.eh_frame*) *(.rodata*) *(.comment) }", "}"])
    script.write_text("\n".join(commands) + "\n", encoding="utf-8")
    dst = tmp / "lib.elf"
    subprocess.run([lld, "-flavor", "gnu", "-pie", "--gc-sections", "-e", ENTRY[0],
                    *["-u" + name for name in ENTRY], "-T", script, *paths, "-o", dst], check=True)
    return dst.read_bytes()


def rebuild(args, tmp):
    node = BASE["NODE"].read_bytes()
    require(digest(node) == BASE["TARGET"], "target digest")
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    lld = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    objects = compile_units(args, tmp)
    ro = section(node, ".rodata")
    names, choices, locations, bounds = constant_placements(objects, ro)
    paths = promote(args, tmp, names, objects)
    fixed = externals(node, args.objdump)
    fixed.update({unit + symbol: locations[value] for (unit, symbol), value in names.items()})
    incs, = hits(ro, section(objects["blocksort"], ".rodata.incs")[1], 32)
    crc, = hits(section(node, ".data"), section(objects["crctable"], ".data.BZ2_crc32Table")[1], 4)
    linked = link(lld, tmp, paths, fixed, incs, crc)
    sections = {}
    for dest, ref in ((".code", ".text"), (".tables", ".rodata"), (".data", ".data")):
        start, body = section(linked, dest)
        base, region = section(node, ref)
        require(body == region[start-base:start-base+len(body)], "section mismatch " + dest)
        sections[dest] = dict(va=start, bytes=len(body), sha256=digest(body))
    start, code = section(linked, ".code")
    require(start == START and len(code) == 67789, "C text span")
    _, frames = BASE["eh_frame_records"](node)
    fdes = {f["start"]: f["end"] for f in frames if start <= f["start"] < start + len(code)}
    symbols = {v: n for n, sec, v in BASE["symbols"](linked) if sec == ".code" and n}
    require(len(fdes) == 21 and symbols.keys() == fdes.keys(), "live symbol and FDE bijection")
    controls = {}
    for key in ("compress.LC19", "compress.LC18", "bz_internal_error"):
        if key == "bz_internal_error":
            wrong = fixed[key] + 1
        else:
            value = names["compress", "." + key.split(".")[1]]
            wrong = next(x for x in choices[value] if x != fixed[key])
        bad = link(lld, tmp, paths, {**fixed, key: wrong}, incs, crc)
        alternate = section(bad, ".code")[1]
        changes = [i for i, (a, b) in enumerate(zip(code, alternate, strict=True)) if a != b]
        require(changes, "unchanged wrong-placement control: " + key)
        controls[key] = dict(incorrect_va=wrong, mismatch_offsets=changes)

    rows = []
    for va, end in sorted(fdes.items()):
        name = symbols[va]
        unit, = [blob for blob in objects.values()
                 if any(s["name"] == ".text." + name for s in BASE["sections"](blob))]
        original = section(unit, ".text." + name)[1]
        body = code[va-start:end-start]
        identity = f"node115-vendor-{va:x}"
        if name.startswith("default_bz"):
            identity = "node115-bzip2-" + name.replace("_", "-")
        if name == "BZ2_bsInitWrite":
            identity = "node115-bzip2-bs-init-write"
        rows.append(dict(id=identity, symbol=name, offset=va-start, length=len(body),
                         sha256=digest(body), source_sha256=digest(original),
                         before_raw_equal_bytes=sum(a == b for a,b in zip(body, original, strict=True))))
    constants = {value.hex(): dict(va=locations[value], aligned_hits=len(options))
                 for value, options in choices.items()}
    report = dict(target_sha256=BASE["TARGET"], crate_sha256=BASE["CRATE"], sections=sections,
                  pool_bounds=bounds, constants=constants, bindings=fixed, controls=controls,
                  records=rows, body_bytes=sum(r["length"] for r in rows))
    return {"linked-code.bin": code, "linked-tables.bin": section(linked, ".tables")[1],
            "linked-data.bin": section(linked, ".data")[1],
            "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--objcopy", required=True)
    parser.add_argument("--objdump", default="objdump")
    parser.add_argument("--output", type=Path, help="write results instead of checking the packet")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        results = rebuild(args, Path(tmp))
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
    for filename, data in results.items():
        if args.output:
            (args.output / filename).write_bytes(data)
        else:
            require((HERE / filename).read_bytes() == data, "changed output: " + filename)
        print(digest(data), filename)
