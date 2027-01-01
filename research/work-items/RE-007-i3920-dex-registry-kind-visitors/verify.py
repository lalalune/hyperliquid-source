#!/usr/bin/env python3
"""Compare both upper DEX kind visitors, including their separate Serde error paths."""
import re
import argparse
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location(
    "limits", HERE.parent / "RE-007-node115-dex-registry-limits/verify.py")
lib = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lib)
read, require, digest = lib.read, lib.require, lib.digest
# visitor, caller, site, expected variants, unknown_variant, Display, custom
SITES = [
    (0x4440220, 0x336A560, 0x336AA36, 0x648A408, 0x2F7FEF0, 0x46DD7F0, 0x3046740),
    (0x5469F10, 0x4B03BC0, 0x4B04096, 0x64A9C20, 0x47D2D80, 0x5616320, 0x4892290),
]
DIAGNOSTICS = {
    45: (0x43FDFF, b"\x11unknown variant `\xc0\x18`, there are no variants\0"),
    106: (0x4365BE, b"\x11unknown variant `\xc0\x0c`, expected \xc0\0"),
}
ERROR = "serde_core2de5Error15unknown_variant17h"
VISITOR = "dex_kind7variant17h"


def table(obj, section):
    entries = list(lib.relocations(obj, section))
    require(section.name.startswith(".data.rel.ro") and
            section.data() == struct.pack("<QQQQ", 0, 4, 0, 4), "object table")
    require([(r[0], r[1]) for r in entries] == [(0, 1), (16, 1)], "table pointers")
    for (_, _, add, _, ref, value), expected in zip(entries, [b"Main", b"Hip3"]):
        require(ref.name.startswith(".rodata") and
                ref.data()[value+add:value+add+4] == expected, "object variant")


def extract(obj, func, role):
    section = obj.get_section(func["st_shndx"])
    body = section.data()
    size = 67 if role == VISITOR else 132
    require(func["st_value"] == 0 and func["st_size"] == len(body) == size, "function size")
    # Rust uses nonzero .rodata symbol offsets for the second diagnostic.
    rela = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(rela["sh_link"])
    fields = []
    for r in rela.iter_relocations():
        off, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        symbol = symbols.get_symbol(r["r_info_sym"])
        idx, value = symbol["st_shndx"], symbol["st_value"]
        ref = obj.get_section(idx) if isinstance(idx, int) else None
        name = symbol.name or ref.name
        require(add == -4 and body[off:off+4] == bytes(4), "unlinked field")
        if role == VISITOR and off == 35:
            require(value == 0, "table offset")
            table(obj, ref)
        elif role == ERROR and off in DIAGNOSTICS:
            literal = DIAGNOSTICS[off][1]
            require(ref.name.startswith(".rodata") and
                    ref.data()[value:value+len(literal)] == literal, "error literal")
        else:
            fragment = {49: ERROR, 33: "core..fmt..Display", 72: "core..fmt..Display",
                        94: "serde_core..de..OneOf", 119: "rmp_serde..decode..Error"}[off]
            require(value == 0 and fragment in name and (off != 119 or "6custom" in name),
                    "wrong symbol")
        fields.append(dict(offset=off, width=4, kind=kind, addend=add, symbol=name, value=value))
    expected = ([(35, 2), (49, 4)] if role == VISITOR else
                [(33, 2), (45, 2), (72, 2), (94, 9), (106, 2), (119, 4)])
    require([(r["offset"], r["kind"]) for r in fields] == expected, "RELA set")
    return func.name, body, fields


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        cmd = "cargo +1.95.0 rustc --release --offline --locked --quiet -- -Csave-temps"
        print(cmd)
        subprocess.run(cmd.split(), cwd=HERE / "probe", check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=tmp))
        found = {}
        for path in (Path(tmp) / "release/deps").glob("dex_kind-*.rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                for role in (VISITOR, ERROR):
                    if role in sym.name and sym["st_info"]["type"] == "STT_FUNC":
                        require(role not in found, "duplicate definition")
                        found[role] = extract(obj, sym, role)
        require(found[VISITOR][2][1]["symbol"] == found[ERROR][0], "error definition")
        return found


def check_fields(body, pc, pins):
    for offset, target in pins.items():
        require(lib.destination(body, pc, offset) == target, f"redirect at {offset:#x}")


def compare(node, fdes, pc, compiled, pins):
    symbol, source, fields = compiled
    require(fdes[pc] == pc + len(source), "target FDE")
    target = read(node, pc, len(source), ".text")
    require([r["offset"] for r in fields] == list(pins), "field order")
    check_fields(target, pc, pins)
    rows = [dict(r, destination=hex(pins[r["offset"]])) for r in fields]
    result = lib.bp.compare(source, target, rows)
    require(result["relocation_qualified"], result)
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        if lib.bp.compare(source, bad, rows)["relocation_qualified"]:
            try:
                check_fields(bad, pc, pins)
            except ValueError:
                continue
            raise ValueError(f"mutation accepted {i:#x}")
    print(hex(pc), result["raw_equal_bytes"], "/", len(source), "raw equal",
          [hex(v) for v in pins.values()], len(source), "mutations rejected")
    return dict(start=pc, end=fdes[pc], symbol=symbol, source_sha256=digest(source),
                target_sha256=digest(target), relocations=rows, comparison=result)


def portable(blob):
    """Drop the hashes rustc derives from the checkout path in symbol names."""
    blob = re.sub(rb"17h[0-9a-f]{16}E", b"17hE", blob)
    return re.sub(rb"Lanon[.][0-9a-f]{32}", b"Lanon", blob)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--prepare", action="store_true")
    args = parser.parse_args()
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    require(compiler.startswith("rustc 1.95.0 "), compiler)
    data = lib.BINARY_PATH.read_bytes()
    require(digest(data) == lib.EXPECTED_BINARY_SHA256, "target")
    print(HERE.name, digest(data), compiler, "capstone", capstone.__version__)
    node = ELFFile(io.BytesIO(data))
    fdes = lib.load_fde_map()
    relative = {r["r_offset"]: r["r_addend"] for r in
                node.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
    read(node, 0x64DFEE0, 8, ".got")
    require(relative[0x64DFEE0] == 0x5C4F1A0 and 0x5C4F1A0 in fdes, "OneOf slot")
    for va, text in DIAGNOSTICS.values():
        require(read(node, va, len(text), ".rodata") == text, "diagnostic")
    (ROOT / "work").mkdir(exist_ok=True)
    obj = build()
    require(obj == build(), "two clean builds")
    registry = lib.bp.load_registry(ROOT)
    base = HERE.relative_to(ROOT).as_posix()
    doc = dict(compiler=compiler, target_sha256=digest(data), windows=[])
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for pc, caller, site, pool, error, display, custom in SITES:
        code = read(node, caller, fdes[caller]-caller, ".text")
        ins = {i.address: i for i in decoder.disasm(code, caller)}
        require(ins[site].bytes[0] == 0xE8 and
                lib.destination(ins[site].bytes, site, 1) == pc, "caller")
        print(hex(site), "->", hex(pc))
        for index, (address, value) in enumerate([(0x45A148, b"Main"), (0x45A1B0, b"Hip3")]):
            slot = pool + 16 * index
            require(relative[slot] == address and
                    read(node, slot+8, 8, ".data.rel.ro") == struct.pack("<Q", 4) and
                    read(node, address, 4, ".rodata") == value, "variant slot")
        require(display in fdes and custom in fdes, "error callees")
        record = compare(node, fdes, pc, obj[VISITOR], {35: pool, 49: error})
        # A redirect to the other valid table/helper must fail even though
        # the two visitors share the exact same unlinked bytes.
        other = SITES[1 - len(doc["windows"])]
        for off, twin in [(35, other[3]), (49, other[4])]:
            bad = bytearray(read(node, pc, 67, ".text"))
            struct.pack_into("<i", bad, off, twin - (pc + off + 4))
            require(lib.bp.compare(obj[VISITOR][1], bad, record["relocations"])["relocation_qualified"],
                    "swap control did not survive the mask")
            try:
                check_fields(bad, pc, {35: pool, 49: error})
            except ValueError:
                print("Rejected swap", hex(pc), hex(off), "->", hex(twin))
            else:
                raise ValueError("accepted twin")
        helper = compare(node, fdes, error, obj[ERROR],
                         {33: display, 45: 0x43FDFF, 72: display, 94: 0x64DFEE0,
                          106: 0x4365BE, 119: custom})
        helper["dependency"] = "vendored-crates"
        record.update(caller=caller, site=site, error_witness=helper)
        w, = [w for w in registry["windows"] if w["target"] == "node115" and
              w["start"] < fdes[pc] and w["end"] > pc]
        require(w["start"] == pc and w["end"] == fdes[pc] and w["component"] == "dex-registry"
                and w["target_body_sha256"] == record["target_sha256"], "registry")
        if args.prepare:
            require(w["source"]["path"].endswith("/placed.bin"), "expected placed predecessor")
        else:
            require(w["source"] == dict(path=base+"/body.bin", encoding="binary", offset=0,
                                        length=67, body_sha256=record["source_sha256"])
                    and w["evidence"] == base+"/records.json" and
                    w["relocations"] == dict(path=w["evidence"],
                        pointer=["windows", len(doc["windows"]), "relocations"]), "new binding")
        doc["windows"].append(record)
    for name, blob in [("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()),
                       ("body.bin", obj[VISITOR][1])]:
        if args.prepare:
            (HERE / name).write_bytes(blob)
        else:
            require(portable((HERE / name).read_bytes()) == portable(blob) and
                    registry["evidence_sha256"][base+"/"+name] == digest((HERE / name).read_bytes()), name)
    print("Both intervals unique", "before replacement" if args.prepare else "after replacement")


if __name__ == "__main__":
    main()
