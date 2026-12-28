"""Reproduce both native secp256k1 C blocks in the node #115 ELF with Rust LLD."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARCHIVES = {
    "0.10.0": "1433bd67156263443f14d603720b082dd3121779323fce20cba2aa07b874bc1b",
    "0.11.0": "dcb913707158fadaf0d8702c2db0e857de66eb003ccfdda5924b5f5ac98efb38",
}
PREFIX = {"0.10.0": "rustsecp256k1_v0_10_0_", "0.11.0": "rustsecp256k1_v0_11_"}
ROOTS = ("context_preallocated_create", "context_preallocated_clone_size",
         "context_preallocated_destroy", "ec_pubkey_serialize",
         "ecdsa_recoverable_signature_parse_compact", "ecdsa_recover")
FLAGS = ["-O3", "-ffunction-sections", "-fdata-sections", "-fPIC", "-m64",
         "-I.", "-Iinclude", "-Isrc", "-DSECP256K1_API=", "-DENABLE_MODULE_ECDH=1",
         "-DENABLE_MODULE_SCHNORRSIG=1", "-DENABLE_MODULE_EXTRAKEYS=1",
         "-DENABLE_MODULE_ELLSWIFT=1", "-DECMULT_GEN_PREC_BITS=4",
         "-DECMULT_WINDOW_SIZE=15", "-DUSE_EXTERNAL_DEFAULT_CALLBACKS=1",
         "-DENABLE_MODULE_RECOVERY=1"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def elf(path):
    return ELFFile(BytesIO(path.read_bytes()))


def symbols(obj):
    return {sym.name: sym for sym in obj.get_section_by_name(".symtab").iter_symbols()
            if sym["st_info"]["type"] == "STT_FUNC"}


def relative(obj):
    return {row["r_offset"]: row["r_addend"]
            for row in obj.get_section_by_name(".rela.dyn").iter_relocations()
            if row["r_info_type"] == 8}


def occurrences(section, pattern, alignment=1):
    data = section.data()
    found = []
    offset = data.find(pattern)
    while offset >= 0:
        va = section["sh_addr"] + offset
        if va % alignment == 0:
            found.append(va)
        offset = data.find(pattern, offset + 1)
    return found


def read(section, address, size):
    offset = address - section["sh_addr"]
    require(0 <= offset and offset + size <= section["sh_size"], section.name + " extent")
    start = section["sh_offset"] + offset
    return section.stream.getbuffer()[start:start + size].tobytes()


def plt_bindings(node):
    """Require a jump through the exact dynamic relocation for each import."""
    plt = node.get_section_by_name(".plt")
    dyn = node.get_section_by_name(".dynsym")
    bindings = {}
    for relocation in node.get_section_by_name(".rela.plt").iter_relocations():
        name = dyn.get_symbol(relocation["r_info_sym"]).name
        if name not in ("__stack_chk_fail", "memset"):
            continue
        require(relocation["r_info_type"] == 7, "expected JUMP_SLOT")
        slot = relocation["r_offset"]
        entry, = [va for va in range(plt["sh_addr"], plt["sh_addr"] + plt["sh_size"], 16)
                  if read(plt, va, 6) == b"\xff\x25" + struct.pack("<i", slot - va - 6)]
        bindings[name] = entry
    require(len(bindings) == 2, "PLT imports")
    return bindings


def rust_callbacks(node, frames, sources):
    """Only inspect separate Rust wrapper functions, outside both C comparison spans."""
    text = node.get_section_by_name(".text")
    ro = node.get_section_by_name(".rodata")
    data = node.get_section_by_name(".data.rel.ro")
    relative_slots = relative(node)
    bindings = {}
    for va in (0x5C4E3C0, 0x5C4E440, 0x5C4E4E0, 0x5C4E560):
        require(frames[va] == va + 120 and va in relative_slots.values(), "Rust callback FDE")
        body = read(text, va, 120)
        # The only LEA into rdx supplies panic_fmt's source Location.
        position, = [m.start() for m in re.finditer(b"\x48\x8d\x15", body)]
        location = va + position + 7 + struct.unpack_from("<i", body, position + 3)[0]
        length, line, column = struct.unpack("<QII", read(data, location + 8, 16))
        filename = read(ro, relative_slots[location], length)
        suffixes = {"0.10.0": b"/z_vendor/secp256k1-sys-0.10.0/src/lib.rs",
                    "0.11.0": b"/z_vendor/secp256k1-sys/src/lib.rs"}
        version, = [v for v, suffix in suffixes.items() if filename.endswith(suffix)]
        source = (sources[version] / "src/lib.rs").read_text(encoding="utf-8").splitlines()
        require(source[line - 1][column - 1:].startswith('panic!("[libsecp256k1]'), "wrapper line")
        declaration = next(s for s in reversed(source[:line]) if s.startswith('pub unsafe extern "C" fn'))
        name = declaration.split("fn ")[1].split("(")[0]
        require(name.startswith(PREFIX[version]) and name.endswith("_callback_fn"), "callback name")
        bindings[name] = dict(va=va, location=location, line=line, column=column)
    require(len(bindings) == 4, "distinct callback definitions")
    return bindings


def compile_objects(cache, cc, work):
    sources, objects, inputs = {}, [], {}
    for version, expected in ARCHIVES.items():
        archive = cache / f"secp256k1-sys-{version}.crate"
        require(digest(archive.read_bytes()) == expected, "crate integrity")
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(work, filter="data")
        root = work / f"secp256k1-sys-{version}"
        sources[version] = root
        src = root / "depend/secp256k1"
        require((src / "COPYING").read_bytes() == (PACKET / "COPYING").read_bytes(), "license")
        flags = FLAGS.copy()
        if version == "0.10.0":
            flags.append("-U_FORTIFY_SOURCE")
        unit = src / "src/secp256k1.c"
        obj = work / f"secp-{version}.o"
        subprocess.run([cc, *flags, "-c", unit, "-o", obj], cwd=src, check=True)
        subprocess.run([cc, *flags, "-S", unit, "-o", obj.with_suffix(".s")], cwd=src, check=True)
        objects.append(obj)
        tables = ["precomputed_ecmult_gen", "precomputed_ecmult"]
        if version == "0.11.0":
            tables.reverse()
        for table in tables:
            output = work / f"{table}-{version}.o"
            subprocess.run([cc, *flags, "-c", f"src/{table}.c", "-o", output], cwd=src, check=True)
            objects.append(output)
        inputs[version] = dict(archive_sha256=expected, flags=flags,
                               vcs=json.loads((root / ".cargo_vcs_info.json").read_text(encoding="utf-8"))["git"]["sha1"])
    return sources, objects, inputs


def link(lld, objects, work, imports, callbacks, layout, literals, got_order):
    text, rodata, got = layout
    lines = [f"{name} = {va:#x};" for name, va in imports.items()]
    for name, callback in callbacks.items():
        lines.append(f"{name} = ADDR(.text) - {text - callback['va']:#x};")
    lines.append("SECTIONS {")
    for addr, placed in sorted(literals.items()):
        lines.append(f" .p.{addr:x} {placed:#x} : {{ *(.p.{addr:x}) }}")
    lines.extend([" .merged 0x430400 : { *(.rodata.cst* .rodata.*.str1.*) }" if not literals else "",
                  f" .rodata {rodata:#x} : {{ *(.rodata .rodata.*) }}",
                  f" .text {text:#x} : {{ *(.text .text.*) }}",
                  f" .got {got:#x} : {{ *(.got) }}",
                  " /DISCARD/ : { *(.eh_frame .comment .note.*) }", "}"])
    script = work / "layout.ld"
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    roots = [prefix + root for prefix in PREFIX.values() for root in ROOTS]
    args = ["-u" + name for name in roots + got_order]
    output = work / "secp.elf"
    subprocess.run([lld, "-flavor", "gnu", "-pie", "--gc-sections", "-e", "0", "-T", script,
                    *args, *objects, "-o", output], check=True)
    return elf(output)


def layout_from_data(node, initial):
    # Intersect the placement candidates from two full, relocation-free SHA transforms.
    target_text = node.get_section_by_name(".text")
    source_text = initial.get_section_by_name(".text")
    anchors = []
    for prefix in PREFIX.values():
        symbol = symbols(initial)[prefix + "sha256_transform"]
        body = read(source_text, symbol["st_value"], symbol["st_size"])
        offset = symbol["st_value"] - source_text["sh_addr"]
        anchors.append({va - offset for va in occurrences(target_text, body, 16)})
    text, = set.intersection(*anchors)
    ro = initial.get_section_by_name(".rodata")
    rodata, = occurrences(node.get_section_by_name(".rodata"), ro.data(), 32)
    # Sort the linked table symbols by the independently recorded RELATIVE slots.
    got = node.get_section_by_name(".got")
    slots = {v: k for k, v in relative(node).items()
             if got["sh_addr"] <= k < got["sh_addr"] + got["sh_size"]}
    ordered = {}
    for sym in initial.get_section_by_name(".symtab").iter_symbols():
        if sym.name.endswith(("_pre_g", "_pre_g_128", "_ecmult_gen_prec_table")):
            va = rodata + sym["st_value"] - ro["sh_addr"]
            if va in slots:
                ordered[slots[va]] = sym.name
    addresses = sorted(ordered)
    require(len(ordered) == 5 and addresses == list(range(addresses[0], addresses[0]+40, 8)), "table GOT")
    return (text, rodata, addresses[0]), [ordered[a] for a in addresses]


def signatures(obj):
    """Capture all instruction bytes and complete source relocation contracts, even dead code."""
    table = obj.get_section_by_name(".symtab")
    result = {}
    for section in obj.iter_sections():
        if not section.name.startswith(".text.") or not section["sh_size"]:
            continue
        fields = []
        relocations = obj.get_section_by_name(".rela" + section.name)
        if relocations:
            for row in relocations.iter_relocations():
                symbol = table.get_symbol(row["r_info_sym"])
                name = symbol.name or obj.get_section(symbol["st_shndx"]).name
                fields.append((row["r_offset"], row["r_info_type"], name, row["r_addend"]))
        result[section.name[6:]] = (section.data(), section["sh_addralign"], fields)
    return result


def collect_literals(initial, objects):
    literals = {}
    functions = symbols(initial)
    for path in objects:
        obj = elf(path)
        table = obj.get_section_by_name(".symtab")
        for name in functions:
            relocs = obj.get_section_by_name(".rela.text." + name)
            if relocs is None:
                continue
            for row in relocs.iter_relocations():
                symbol = table.get_symbol(row["r_info_sym"])
                if not symbol.name.startswith(".LC"):
                    continue
                section = obj.get_section(symbol["st_shndx"])
                require(section["sh_flags"] & 16, "expected SHF_MERGE")
                unit = section["sh_entsize"]
                data = section.data()[symbol["st_value"]:]
                literal = data[:data.index(0)+1] if unit == 1 else data[:unit]
                literals[path, symbol.name] = (literal, unit, section["sh_addralign"])
    return literals


def place_literals(ro, literals):
    # Use the interval between the outermost *unique* 16-byte constants to
    # distinguish identical sequences in other constant pools.
    hits = {item: occurrences(ro, item[0], item[2]) for item in set(literals.values())}
    unique = [places[0] for (_, unit, _), places in hits.items() if unit == 16 and len(places) == 1]
    lo, hi = min(unique), max(unique)
    result, evidence = {}, {}
    for (value, unit, alignment), candidates in hits.items():
        valid = candidates
        if unit == 16:
            valid = [a for a in candidates if lo <= a <= hi]
        if unit == 8:
            valid = [a for a in candidates if a > hi]
        require(len(valid) == 1, f"ambiguous {unit}-byte pool placement for {value.hex()}")
        address, = valid
        result[value] = address
        evidence[address] = dict(sha256=digest(value), size=len(value), alignment=alignment,
                                 unit=unit, aligned_hits=candidates)
    return result, evidence


def split_literals(cc, path, literals, placements):
    """Give each live GCC merge literal a section that can be placed in the linker script."""
    directives = {}
    for (owner, name), (value, unit, alignment) in literals.items():
        if owner == path:
            flags = "aMS" if unit == 1 else "aM"
            label = f".p.{placements[value]:x}"
            directives[name + ":"] = [f'\t.pushsection {label},"{flags}",@progbits,{unit}',
                                      f"\t.balign {alignment}"]
    source = []
    inside = False
    for line in path.with_suffix(".s").read_text(encoding="utf-8").splitlines():
        if inside and not re.match(r"^\s*\.(byte|long|value|quad|string|ascii|zero)\s", line):
            source.append("\t.popsection")
            inside = False
        if line in directives:
            source.extend(directives.pop(line))
            inside = True
        source.append(line)
    require(not inside and not directives, "unplaced or unfinished literal")
    placed = path.with_name("placed-" + path.name)
    asm = placed.with_suffix(".s")
    asm.write_text("\n".join(source) + "\n", encoding="utf-8")
    subprocess.run([cc, "-c", asm, "-o", placed], check=True)
    before = signatures(elf(path))
    require(before == signatures(elf(placed)), "instruction or relocation drift in split assembly")
    for section in elf(placed).iter_sections():
        if section.name.startswith(".p."):
            address = int(section.name[3:], 16)
            require(placements[section.data()] == address, "literal changed during splitting")
    return placed, before


def prior_census():
    indexed = {}
    for packet in ("vendor", "native-libs-wave2"):
        directory = PACKET.parent / f"RE-002-node115-{packet}-census"
        for index, row in enumerate(json.loads((directory / "census.json").read_bytes())["records"]):
            if row["crate"] != "secp256k1-sys":
                continue
            va = row["start"]
            identifier = f"node115-vendor-{va:x}" if packet == "vendor" else f"node115-native-w2-{index + 1:04d}"
            indexed[va] = (identifier, row["source_body_sha256"], row["target_body_sha256"])
    return indexed


def measure(node, frames, linked, original):
    text = linked.get_section_by_name(".text")
    start = text["sh_addr"]
    code = text.data()
    target = read(node.get_section_by_name(".text"), start, len(code))
    require(code == target, "complete contiguous text mismatch")
    funcs = symbols(linked)
    expected = {(va, end) for va, end in frames.items() if start <= va < start + len(code)}
    require({(s["st_value"], s["st_value"] + s["st_size"]) for s in funcs.values()} == expected,
            "source symbol and target FDE partitions differ")
    prior = prior_census()
    records = []
    for name, sym in sorted(funcs.items(), key=lambda pair: pair[1]["st_value"]):
        va, size = sym["st_value"], sym["st_size"]
        offset = va - start
        body = code[offset:offset + size]
        obj, _, fields = original[name]
        require(len(obj) == size, "link changed function length")
        identifier = f"node115-secp-{va:x}"
        if va in prior:
            identifier, earlier, native = prior[va]
            require((earlier, native) == (digest(obj), digest(body)), "earlier object or target drift")
        records.append(dict(id=identifier, symbol=name, start=va, end=va + size, offset=offset,
                            sha256=digest(body), unlinked_sha256=digest(obj),
                            before_raw_equal_bytes=sum(a == b for a, b in zip(obj, body)),
                            relocations=len(fields)))
    require(len(records) == 103 and len(records) - len(prior) == 4, "unexpected comparison scope")
    return code, records


def build(args, work):
    capture = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(capture) == TARGET, "node #115 identity")
    node = ELFFile(BytesIO(capture))
    _, unwind = eh_frame_records(capture)
    frames = {f["start"]: f["end"] for f in unwind}
    sources, objects, inputs = compile_objects(args.cache, args.cc, work)
    callbacks = rust_callbacks(node, frames, sources)
    imports = plt_bindings(node)
    # This GC-only pass determines the live set before resolving merged constants.
    trial = link(args.lld, objects, work, imports, callbacks, (0x6000000, 0x900000, 0x7000000), {}, [])
    layout, order = layout_from_data(node, trial)
    literals = collect_literals(trial, objects)
    addresses, evidence = place_literals(node.get_section_by_name(".rodata"), literals)
    original = {}
    section_count = relocation_count = 0
    for index in (0, 3):
        objects[index], sections = split_literals(args.cc, objects[index], literals, addresses)
        section_count += len(sections)
        relocation_count += sum(len(s[2]) for s in sections.values())
        for name in sections.keys() & original.keys():
            require(name not in symbols(trial), "ambiguous live source section")
        original.update(sections)
    anchors = {a: a for a in evidence}
    linked = link(args.lld, objects, work, imports, callbacks, layout, anchors, order)
    code, records = measure(node, frames, linked, original)
    rodata = linked.get_section_by_name(".rodata").data()
    require(read(node.get_section_by_name(".rodata"), layout[1], len(rodata)) == rodata, "data block")
    for address, item in evidence.items():
        data = linked.get_section_by_name(f".p.{address:x}").data()
        require(digest(data) == item["sha256"], "merged literal mismatch")
    got = relative(linked)
    slots = relative(node)
    require(len(got) == 5 and all(slots[k] == a for k, a in got.items()), "GOT link mismatch")

    def differences(variant):
        altered = variant.get_section_by_name(".text").data()
        require(len(altered) == len(code) and altered != code, "placement control failed")
        return [i for i, (a, b) in enumerate(zip(altered, code)) if a != b]

    alternate = anchors.copy()
    pool8, = [a for a, item in evidence.items() if item["unit"] == 8]
    alternate[pool8] = min(evidence[pool8]["aligned_hits"])
    negative = link(args.lld, objects, work, imports, callbacks, layout, alternate, order)
    literal_differences = differences(negative)
    swapped = link(args.lld, objects, work, imports, callbacks, layout, anchors,
                   [order[1], order[0], *order[2:]])
    result = dict(target_sha256=TARGET, sources=inputs, imports=imports, callbacks=callbacks,
                  source_sections=section_count, source_relocations=relocation_count,
                  text_va=layout[0], text_bytes=len(code), text_sha256=digest(code),
                  body_bytes=sum(r["end"] - r["start"] for r in records),
                  rodata_va=layout[1], rodata_bytes=len(rodata), rodata_sha256=digest(rodata),
                  got=got, got_order=order, literals=dict(sorted(evidence.items())),
                  controls=dict(wrong_literal=alternate[pool8], wrong_literal_offsets=literal_differences,
                                swapped_got_offsets=differences(swapped)), records=records)
    report = (json.dumps(result, indent=2) + "\n").encode()
    return {"linked-code.bin": code, "linked-comparison.json": report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--lld", required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as name:
        outputs = build(args, Path(name))
    for filename, data in outputs.items():
        if args.output_dir:
            (args.output_dir / filename).write_bytes(data)
        else:
            require((PACKET / filename).read_bytes() == data, filename + " drift")
        print(f"{digest(data)}  {filename}")


if __name__ == "__main__":
    main()
