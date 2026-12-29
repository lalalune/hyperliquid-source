"""Build the diagnostic source and authenticate its code and formatting operands against node #115."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents
from freeze_snapshot_115 import read_va, relative_relocations

CENSUS = HERE.parent / "RE-012-node115-wave20-fp-base-node-forks-census/census.py"
ROOTS = {
    "liner": (0x14c3ac0, "base/src/liner.rs", 75, 29, (0x1500960,), 0x14c4d00),
    "child": (0x1565e50, "base/src/ren.rs", 209, 21, (0x156d7e0,), 0x1569f30),
    "launch": (0x1565ec0, "base/src/ren.rs", 262, 21, (0x1500960, 0x15343d0), 0x1569f30),
}
FLAGS = ["--edition=2024", "-C", "opt-level=3", "-C", "overflow-checks=on",
         "-C", "relocation-model=pie"]
GOT = {"Display3fmt": 0x5ca84b0, "panic_fmt": 0x1680e80, "panic_in_cleanup": 0x1680cab}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(out):
    obj = out / "diagnostics.o"
    cmd = ["rustc", "+1.95.0", *FLAGS]
    source = HERE.relative_to(ROOT)
    subprocess.run([*cmd, "--crate-type=lib", "--crate-name=diagnostics", "--emit=obj",
                    "-C", "codegen-units=1", source / "diagnostics.rs", "-o", obj], cwd=ROOT, check=True)
    thin = out / "thin"
    thin.mkdir(exist_ok=True)
    subprocess.run([*cmd, "--crate-type=bin", "--crate-name=diagnostic_harness", "-C", "codegen-units=16",
                    "-C", "lto=thin", "-C", "save-temps=yes", "--out-dir", thin, source / "formatters.rs"],
                   cwd=ROOT, check=True)
    return obj, thin


def object_records(obj):
    raw = obj.read_bytes()
    secs = sections(raw)
    payload = {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in secs if s["type"] != 8}
    meta, = json.loads(subprocess.check_output(["llvm-readobj", "--elf-output-style=JSON", "--relocations",
                                                 "--expand-relocs", "--symbols", obj]))
    rels = {secs[s["SectionIndex"]]["name"].removeprefix(".rela"): [r["Relocation"] for r in s["Relocs"]]
            for s in meta["Relocations"]}
    syms = [s["Symbol"] for s in meta["Symbols"]]
    return payload, rels, syms


def symbol_data(payload, symbol):
    return payload[symbol["Section"]["Name"]][symbol["Value"]:]


def native_displacement(raw, base, offset):
    return base + offset + 4 + struct.unpack_from("<i", raw, offset)[0]


def check_roots(image, frames, links, obj):
    payload, rels, syms = object_records(obj)
    found = []
    archive = bytearray()
    for name, (va, path, line, col, formatters, drop) in ROOTS.items():
        s, = (s for s in syms if s["Type"]["Name"] == "Function" and
              s["Name"]["Name"].startswith(f"_ZN11diagnostics{len(name)}{name}17h"))
        section = s["Section"]["Name"]
        body = payload[section]
        target = read_va(image, va, frames[va]["end"] - va)
        require(s["Size"] == len(body) == len(target) and s["Value"] == 0, "root extent")
        bindings = []
        masks = []
        formats = []
        seen = set()
        for r in rels[section]:
            off, kind = r["Offset"], r["Type"]["Value"]
            src = syms[r["Symbol"]["Value"]]
            symbol = r["Symbol"]["Name"]
            dest = native_displacement(target, va, off)
            require(r["Addend"] == 2**64 - 4 and body[off:off + 4] == bytes(4), "source displacement")
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
            edge = dict(offset=off, source_symbol=symbol, target_operand=hex(dest))
            if kind == 9:
                suffix, = (k for k in GOT if symbol.endswith(k))
                require(links[dest] == GOT[suffix], "GOT helper mismatch")
                edge["target"] = hex(links[dest])
                seen.add(suffix)
            elif kind == 2 and symbol.startswith(".text."):
                require(dest == formatters[len(formats)], "formatter destination")
                formats.append(dest)
            elif kind == 2 and src["Section"]["Name"].startswith(".rodata"):
                template = symbol_data(payload, src)[:src["Size"]]
                require(template and read_va(image, dest, len(template)) == template, "format literal")
                edge["template_hex"] = template.hex()
                seen.add("template")
            elif kind == 2 and symbol.startswith(".data.rel.ro"):
                length, l, c = struct.unpack("<QII", read_va(image, dest + 8, 16))
                require((read_va(image, links[dest], length).decode(), l, c) == (path, line, col),
                        "captured panic location")
                file_ref, = rels[src["Section"]["Name"]]
                require(file_ref["Offset"] == 0 and file_ref["Type"]["Value"] == 1, "source panic location")
                filename = symbol_data(payload, syms[file_ref["Symbol"]["Value"]])[file_ref["Addend"]:]
                _, length, l, c = struct.unpack("<QQII", symbol_data(payload, src))
                edge["source_location"] = [filename[:length].decode(), l, c]
                edge["target_location"] = [path, line, col]
                seen.add("location")
            elif kind == 4 and "drop_in_place" in symbol:
                require("std..io..error..Error" in symbol and dest == drop, "destructor")
                edge["source_bytes"] = len(symbol_data(payload, src))
                edge["target_bytes"] = frames[dest]["end"] - dest
                seen.add("drop")
            else:
                require(kind == 4 and symbol == "_Unwind_Resume" and dest == 0x63f0a50, "unwind PLT")
                seen.add("unwind")
            bindings.append(edge)
        require(tuple(formats) == formatters and seen == set(GOT) | {"template", "location", "drop", "unwind"},
                "missing linked operand")
        result = compare(body, target, masks)
        require(result["relocation_qualified"], "root mismatch")
        require(not compare(bytes([body[0] ^ 1]) + body[1:], target, masks)["relocation_qualified"],
                "changed prologue")
        found.append(dict(role=name, start=va, end=frames[va]["end"], target_sha256=sha(target),
                          source_sha256=sha(body), source_offset=len(archive), comparison=result,
                          relocations=masks, bindings=bindings, fde=hex(frames[va]["fde"]),
                          cie=hex(frames[va]["cie"]), lsda=hex(frames[va]["lsda"])))
        archive.extend(body)
    return found, archive


def cleanup_control(census, out, image, frames):
    # Removing the vtable use allows rustc to pass the error by value to drop glue.
    src = (HERE / "diagnostics.rs").read_text(encoding="utf-8").split("// The vtable also")[0]
    src = src.replace("use std::fmt::Display;\n", "")
    probe = out / "plain.rs"
    probe.write_text(src, encoding="utf-8")
    obj = out / "plain.o"
    subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-type=lib", "--crate-name=diagnostics",
                    "--emit=obj", "-C", "codegen-units=1", probe, "-o", obj], cwd=ROOT, check=True)
    inputs = list(census["object_functions"](obj.read_bytes()))
    rows = []
    for role, (va, *_) in ROOTS.items():
        _, body, rels = next(r for r in inputs if r[0].startswith(f"_ZN11diagnostics{len(role)}{role}17h"))
        target = read_va(image, va, frames[va]["end"] - va)
        result = compare(body, target, rels)
        only, = result["non_relocation_difference_offsets"]
        require(body[only] == 0x8b and target[only] == 0x8d and
                body[only-1:only+4] == bytes.fromhex("488b7c2408"), "drop argument control")
        rows.append(dict(role=role, source_sha256=sha(body), offset=only, target_va=hex(va + only),
                         source_instruction=body[only-1:only+4].hex(),
                         native_instruction=target[only-1:only+4].hex()))
    return rows


def check_unwind_import(image, secs):
    stub = read_va(image, 0x63f0a50, 6)
    require(stub[:2] == bytes.fromhex("ff25"), "unwind PLT instruction")
    slot = native_displacement(stub, 0x63f0a50, 2)
    tables = {s["name"]: s for s in secs}
    rel = tables[".rela.plt"]
    info, = (info for off, info, addend in struct.iter_unpack("<QQq", read_va(image, rel["address"], rel["size"]))
             if off == slot and info & 0xffffffff == 7 and addend == 0)
    idx, = struct.unpack("<I", read_va(image, tables[".dynsym"]["address"] + 24 * (info >> 32), 4))
    name = b"_Unwind_Resume\x00"
    require(read_va(image, tables[".dynstr"]["address"] + idx, len(name)) == name, "unwind import name")
    return dict(stub="0x63f0a50", slot=hex(slot), name="_Unwind_Resume")


def check_formatters(census, image, frames, thin):
    expected = {0x1500960: "Display", 0x15343d0: "Debug", 0x156d7e0: "Debug",
                0x5ca73b0: "ChildNt"}
    results = {}
    for obj in sorted(thin.glob("*.rcgu.o")):
        for name, body, rels in census["object_functions"](obj.read_bytes()):
            for va, marker in expected.items():
                if marker not in name or len(body) != frames[va]["end"] - va:
                    continue
                target = read_va(image, va, len(body))
                result = compare(body, target, rels)
                if va == 0x5ca73b0:
                    if not ("5ChildNt" in name and name.endswith("5Debug3fmt")):
                        continue
                elif not result["relocation_qualified"]:
                    continue
                if va == 0x156d7e0:
                    _, table, _ = object_records(obj)
                    r, = next(v for k, v in table.items() if k.endswith(name))
                    if "5ChildNt" not in r["Symbol"]["Name"] or not r["Symbol"]["Name"].endswith("5Debug3fmt"):
                        continue
                require(va not in results, "ambiguous formatter evidence")
                results[va] = dict(start=hex(va), source_symbol=name, source_sha256=sha(body),
                                   target_sha256=sha(target), relocations=rels, comparison=result)
    require(results.keys() == expected.keys(), "missing formatter")
    return list(results.values())


def run(out):
    out.mkdir(parents=True, exist_ok=True)
    census = runpy.run_path(str(CENSUS))
    image, secs, _ = census["load_target"]()
    _, fdes, _ = fde_extents(image)
    frames = {f["start"]: f for f in fdes if f["section"] == ".text"}
    links = relative_relocations(image)
    obj, thin = build(out)
    roots, archive = check_roots(image, frames, links, obj)
    formatters = check_formatters(census, image, frames, thin)
    slot = native_displacement(read_va(image, 0x156d7e0, 9), 0x156d7e0, 5)
    require(links[slot] == 0x5ca73b0, "child formatter GOT")
    labels = {}
    for site, label in [(0x5ca73ca, b"Child"), (0x5ca73e8, b"stdin"),
                        (0x5ca7410, b"stdout"), (0x5ca742d, b"stderr")]:
        insn = read_va(image, site, 7)
        require(insn[:3] == bytes.fromhex("488d35"), "formatter LEA")
        va = native_displacement(insn, site, 3)
        require(read_va(image, va, len(label)) == label, "formatter label")
        labels[label.decode()] = dict(site=hex(site), data=hex(va))
    report = dict(target_sha256=sha(image), rustc=subprocess.check_output(["rustc", "+1.95.0", "-vV"],
                  text=True).splitlines(), sources={p:sha((HERE/p).read_bytes()) for p in ("diagnostics.rs","formatters.rs")},
                  roots=roots, thin_formatters=formatters, child_slot=hex(slot), child_labels=labels,
                  cleanup_controls=cleanup_control(census, out, image, frames), unwind_import=check_unwind_import(image, secs))
    (out / "comparisons.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out / "bodies.bin").write_bytes(archive)
    print(f'{len(roots)} root FDEs, {len(archive)} bytes, {sum(r["comparison"]["raw_equal_bytes"] for r in roots)} raw equal')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    run(parser.parse_args().output.resolve())
