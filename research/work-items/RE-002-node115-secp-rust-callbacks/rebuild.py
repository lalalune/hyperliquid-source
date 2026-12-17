"""Verify both published secp256k1-sys callback pairs with their Rust Display helpers."""
import argparse
from bisect import bisect_left
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
C = runpy.run_path(str(PACKET.parent / "RE-002-node115-secp-c-link/rebuild.py"))
ROOT = C["ROOT"]
require, digest, read = C["require"], C["digest"], C["read"]
# The two independently compiled context layouts are identical. Their array
# order is a hypothesis, tested by the separate Rust source-location records.
CONTEXTS = {"0.10.0": 0x64DA2C0, "0.11.0": 0x64DA3A0}
FLAGS = ["--crate-name=secp256k1_sys", "--edition=2021", "-Copt-level=3", "-Ccodegen-units=1",
         "-Coverflow-checks=on", "--cfg", 'feature="recovery"', "--cfg", 'feature="std"',
         "--cfg", 'feature="alloc"']
PAD = "_RNvMsa_NtCsgEmfK2I1SDS_4core3fmtNtB5_9Formatter3pad"


def build_rust(source, version, rodata, work):
    suffix = b"/z_vendor/secp256k1-sys" + (b"-0.10.0" if version == "0.10.0" else b"")
    path = suffix + b"/src/lib.rs\0"
    offset, = C["occurrences"](rodata, path)
    end = offset - rodata["sh_addr"]
    data = rodata.data()
    absolute = data[data.rindex(b"\0", 0, end) + 1:end] + suffix
    require(absolute.startswith(b"/"), "expected absolute vendor path")
    args = ["rustc", "+1.95.0", source / "src/lib.rs", *FLAGS,
            f"--remap-path-prefix={source}={absolute.decode()}"]
    archive = work / f"wrapper-{version}.a"
    plain = work / f"plain-{version}.o"
    subprocess.run([*args, "--crate-type=staticlib", "-Clto=thin", "-Cembed-bitcode=yes",
                    "-o", archive], check=True)
    subprocess.run([*args, "--crate-type=lib", "--emit=obj", "-Clto=off",
                    "-o", plain], check=True)
    members = subprocess.check_output(["ar", "t", archive], text=True).splitlines()
    member, = [name for name in members if ".secp256k1_sys." in name]
    obj = ELFFile(BytesIO(subprocess.check_output(["ar", "p", archive, member])))
    return obj, C["elf"](plain)


def wrapper_addresses(context, prefix, obj, relro, slots):
    """Read C static initializer slots, without reading the Rust callback bodies."""
    name = ".data.rel.ro." + prefix + "context_static_"
    raw = obj.get_section_by_name(name).data()
    require(len(raw) == 208 and raw == read(relro, context, len(raw)), "context template")
    symbols = obj.get_section_by_name(".symtab")
    destinations = {}
    fields = []
    for row in obj.get_section_by_name(".rela" + name).iter_relocations():
        require(row["r_info_type"] == 1 and row["r_addend"] == 0, "context pointer")
        symbol = symbols.get_symbol(row["r_info_sym"]).name
        field = context + row["r_offset"]
        fields.append(field)
        destinations[symbol] = slots[field]
    # Scan the full RELRO section for exactly this pair of pointer offsets,
    # with no additional RELATIVE relocation anywhere in the 208-byte record.
    offsets = sorted(k - context for k in fields)
    require(offsets == [0xa8, 0xb8], "context layout")
    first, last = relro["sh_addr"], relro["sh_addr"] + relro["sh_size"]
    keys = sorted(k for k in slots if first <= k < last)
    matches = []
    for k in keys:
        base = k - offsets[0]
        if base < first or base + len(raw) > last or base + offsets[1] not in slots:
            continue
        if bisect_left(keys, base + len(raw)) - bisect_left(keys, base) != len(offsets):
            continue
        if read(relro, base, len(raw)) == raw:
            matches.append(base)
    require(matches == list(CONTEXTS.values()), "unexpected context candidate set")
    require(set(destinations) == {prefix + "default_error_callback_fn",
                                  prefix + "default_illegal_callback_fn"}, "context callback pair")
    return destinations


def got_bindings(node, slots):
    """Resolve only names in the pre-existing, separately authenticated libcore census."""
    records = json.loads((PACKET.parent / "RE-002-node115-std-census/census.json").read_bytes())["records"]
    got = node.get_section_by_name(".got")
    addresses = {}
    for k, va in slots.items():
        if got["sh_addr"] <= k < got["sh_addr"] + got["sh_size"]:
            addresses.setdefault(va, []).append(k)
    text = node.get_section_by_name(".text")
    bindings = {}
    for row in records:
        if row["dependency"] != "rust-core" or row["start"] not in addresses:
            continue
        names = [row["symbol"], *(s["symbol"] for s in row.get("identical_sources", []))]
        for name in names:
            if name != PAD and not name.endswith(("9panic_fmt", "24panic_const_add_overflow",
                                                   "19panic_cannot_unwind")):
                continue
            body = read(text, row["start"], row["end"] - row["start"])
            require(digest(body) == row["target_body_sha256"], "target libcore body drift")
            address, = addresses[row["start"]]
            require(name not in bindings, "duplicate libcore target")
            bindings[name] = dict(slot=address, target=row["start"], census_symbol=row["symbol"])
    require(len(bindings) == 4, "missing libcore GOT binding")
    return bindings


def location_va(obj, section, slots, rodata, relro):
    relocation, = obj.get_section_by_name(".rela" + section.name).iter_relocations()
    require(relocation["r_info_type"] == 1 and relocation["r_offset"] == 0, "Rust path pointer")
    name = obj.get_section_by_name(".symtab").get_symbol(relocation["r_info_sym"])
    start = name["st_value"] + relocation["r_addend"]
    raw = section.data()
    pointer, length, line, column = struct.unpack("<QQII", raw)
    path = obj.get_section(name["st_shndx"]).data()[start:start + length]
    require(pointer == 0 and path.endswith(b"/src/lib.rs"), "compiled source path")
    filename, = C["occurrences"](rodata, path)
    addr, = [k for k, v in slots.items() if v == filename
             and relro["sh_addr"] <= k <= relro["sh_addr"] + relro["sh_size"] - len(raw)
             and read(relro, k, len(raw)) == raw]
    return addr, f"lib.rs:{line}:{column}"


def formatter(obj):
    name, = [section.name for section in obj.iter_sections()
             if section.name.startswith(".text.") and "core..fmt..Display$GT$3fmt" in section.name]
    return name


def place(obj, section_name, va, display, got, slots, rodata, relro):
    """Apply x86-64 S+A-P for PC32 and GOT(S)+A-P for GOTPCREL."""
    source = obj.get_section_by_name(section_name).data()
    formed = bytearray(source)
    wrong = bytearray(source)
    fields = []
    symbols = obj.get_section_by_name(".symtab")
    for row in obj.get_section_by_name(".rela" + section_name).iter_relocations():
        offset, kind, addend = row["r_offset"], row["r_info_type"], row["r_addend"]
        require(addend == -4 and source[offset:offset+4] == bytes(4), "unlinked source field")
        sym = symbols.get_symbol(row["r_info_sym"])
        if kind == 9:
            label = sym.name
            addr = got[label]["slot"]
        else:
            require(kind == 2, "unexpected text relocation")
            section = obj.get_section(sym["st_shndx"])
            if section.name.startswith(".rodata"):
                start = sym["st_value"]
                value = section.data()[start:start + sym["st_size"]]
                require(len(value) in (36, 52) and b"[libsecp256k1]" in value, "panic format")
                addr, = C["occurrences"](rodata, value)
                label = "format"
            elif section.name.startswith(".data.rel.ro"):
                addr, label = location_va(obj, section, slots, rodata, relro)
            else:
                require(section.name == formatter(obj) and sym["st_value"] == 0, "unknown helper reference")
                addr, label = display, "Display::fmt"
        struct.pack_into("<i", formed, offset, addr + addend - (va + offset))
        # One adjacent GOT slot per function is enough to disprove raw equality.
        altered = addr + 8 if kind == 9 and (label == PAD or label.endswith("9panic_fmt")) else addr
        struct.pack_into("<i", wrong, offset, altered + addend - (va + offset))
        fields.append(dict(offset=offset, kind=kind, addend=addend, name=label, destination=addr))
    return source, bytes(formed), bytes(wrong), fields


def rebuild(args, work):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == C["TARGET"], "node #115 SHA")
    node = ELFFile(BytesIO(image))
    _, unwind = C["eh_frame_records"](image)
    frames = {f["start"]: f["end"] for f in unwind}
    text, rodata, relro = [node.get_section_by_name(name) for name in (".text", ".rodata", ".data.rel.ro")]
    slots = C["relative"](node)
    got = got_bindings(node, slots)
    roots, objects, _ = C["compile_objects"](args.cache, args.cc, work)
    archive = bytearray()
    records, negatives, swapped = [], [], []
    for version, root in roots.items():
        require((root / "LICENSE").read_bytes() == (PACKET / "CC0-1.0").read_bytes(), "wrapper license")
        prefix = C["PREFIX"][version]
        c_obj, = [p for p in objects if p.name == f"secp-{version}.o"]
        callbacks = wrapper_addresses(CONTEXTS[version], prefix, C["elf"](c_obj), relro, slots)
        obj, plain = build_rust(root, version, rodata, work)
        fmt = formatter(obj)
        fmt_source = obj.get_section_by_name(fmt).data()
        plain_source = plain.get_section_by_name(formatter(plain)).data()
        require(len(fmt_source) == 19 and plain_source[:15] != fmt_source[:15], "non-LTO helper control")
        negatives.append(dict(version=version, plain_sha256=digest(plain_source),
                              differing_opcode_positions=[i for i in range(15) if plain_source[i] != fmt_source[i]]))
        # Keep only both callbacks and their referenced Display thunk. The
        # unreferenced context_create/destroy sections are discarded.
        retained = [fmt, *sorted(".text." + name for name in callbacks)]
        sections = [s for s in obj.iter_sections() if s.name in retained]
        require([s.name for s in sections] == retained and
                all(s["sh_addralign"] == 16 for s in sections), "Rust section order")
        span = (len(fmt_source) + 15) & ~15
        display = min(callbacks.values()) - span
        other, = [ctx for v, ctx in CONTEXTS.items() if v != version]
        peer = wrapper_addresses(other, prefix, C["elf"](c_obj), relro, slots)
        for symbol, peer_va in peer.items():
            _, wrong, _, _ = place(obj, ".text." + symbol, peer_va, min(peer.values()) - span,
                                   got, slots, rodata, relro)
            target = read(text, peer_va, len(wrong))
            offsets = [i for i, (a, b) in enumerate(zip(wrong, target)) if a != b]
            require(offsets, "swapped context unexpectedly matches")
            swapped.append(dict(symbol=symbol, wrong_context=other, wrong_start=peer_va,
                                differing_offsets=offsets))
        sections = {fmt: display, **{".text." + name: va for name, va in callbacks.items()}}
        for name, va in sorted(sections.items(), key=lambda item: item[1]):
            raw, linked, wrong, fields = place(obj, name, va, display, got, slots, rodata, relro)
            native = read(text, va, len(linked))
            require(frames[va] == va + len(raw) and linked == native, f"function mismatch {va:#x}")
            require(wrong != native, "wrong GOT control passed")
            identifier = f"node115-secp-display-{va:x}" if name == fmt else f"node115-revm-w18-{va:x}"
            records.append(dict(id=identifier, symbol=name[6:], version=version, start=va, length=len(linked),
                                offset=len(archive), sha256=digest(linked), unlinked_sha256=digest(raw),
                                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, native)),
                                wrong_slot_mismatches=sum(a != b for a, b in zip(wrong, native)), fields=fields))
            archive.extend(linked)
    require(len(archive) == 518 and len(records) == 6, "unexpected aggregate")
    result = dict(target_sha256=C["TARGET"], inputs=C["ARCHIVES"], contexts=CONTEXTS,
                  shared_flags=FLAGS, got=got, non_lto_controls=negatives,
                  swapped_context_controls=swapped, records=records)
    return {"linked-code.bin": bytes(archive), "linked-comparison.json": (json.dumps(result, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
