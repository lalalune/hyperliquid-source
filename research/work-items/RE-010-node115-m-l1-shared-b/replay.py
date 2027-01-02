"""Whole OrderBuilderInfo Debug tables, from ThinLTO objects to both PIEs."""
import importlib.util
import json
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).parent.resolve()
ROOT = Path.cwd()
spec = importlib.util.spec_from_file_location(
    "order", HERE.parent / "RE-001-node115-l1shared-high-orderbuilder/verify.py")
order = importlib.util.module_from_spec(spec)
spec.loader.exec_module(order)
from byte_progress import compare_data, digest, require

Image = order.tag3.Image
DATA = ".data.rel.ro"
# consumer, PC32 offset in its FDE, callback, observed table
EDGES = [
    ("order", 75, "user", 0x64b11a8),
    ("order", 113, "fee", 0x64b6c40),
    ("order", 141, "vector", 0x64b6c60),
    ("vector", 82, "item", 0x64a1950),
    ("item", 110, "share", 0x64b6b00),
    ("item", 70, "user", 0x64b11a8),
]


def build(d):
    for name, sha in [
        ("address.rs", "f5768c48ca2099d585f7bd69cea8c8f195e80efc3f9baa48d20f8341a5dc2273"),
        ("probe.rs", "1f7e887e86a2da3a6264521dcb1ace20e1a5c7915b1f0a91ac53c4ffd4e46eaa"),
    ]:
        shutil.copyfile(order.sub.HERE / name, d / name)
        require(digest((d / name).read_bytes()) == sha, name)
    base = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
            "-Clto=thin", "-Ccodegen-units=16", "-Csave-temps", "-Clink-arg=-Wl,--emit-relocs"]
    for args in [["--crate-type=rlib", "address.rs"], ["--extern", "address=libaddress.rlib", "probe.rs"]]:
        print(" ".join(base + args))
        subprocess.run(base + args, cwd=d, env=dict(os.environ, TMPDIR=str(d)), check=True)


def object_table(d, consumer, offset, callback):
    """Follow the consumer relocation into a dedicated input section."""
    for path in sorted(d.glob("probe.probe.*.rcgu.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            refs = elf.get_section_by_name(".rela.text." + consumer)
            if refs is None:
                continue
            syms = elf.get_section(refs["sh_link"])
            ref, = [r for r in refs.iter_relocations() if r["r_offset"] == offset]
            sym = syms.get_symbol(ref["r_info_sym"])
            if sym["st_shndx"] == "SHN_UNDEF":
                owners = []
                for obj in sorted(d.glob("probe.*.rcgu.o")):
                    other = ELFFile(io.BytesIO(obj.read_bytes()))
                    for definition in other.get_section_by_name(".symtab").get_symbol_by_name(sym.name) or []:
                        if definition["st_shndx"] != "SHN_UNDEF":
                            owners.append((other, definition))
                (elf, sym), = owners
                require(sym["st_size"] == 32, "external table size")
            sec = elf.get_section(sym["st_shndx"])
            require(ref["r_info_type"] == 2 and sym["st_value"] + ref["r_addend"] == -4,
                    "PC32 to section start")
            require(sec.name.startswith(DATA + ".") and sec["sh_size"] == 32
                    and sec["sh_addralign"] == 8, "input section extent")
            rel = elf.get_section_by_name(".rela" + sec.name)
            slot, = rel.iter_relocations()
            require((slot["r_offset"], slot["r_info_type"], slot["r_addend"]) == (24, 1, 0),
                    "input method relocation")
            method = elf.get_section(rel["sh_link"]).get_symbol(slot["r_info_sym"])
            name = method.name or elf.get_section(method["st_shndx"]).name.removeprefix(".text.")
            require(name == callback and method["st_value"] == 0, "input method symbol")
            return sec.data(), sec.name
    raise ValueError(consumer)


def slots(image, va):
    return [(p-va, info, a) for p, info, a in image.rela(".rela.dyn") if va <= p < va+32]


def check(raw, actual, rels, method):
    require(len(raw) == 32 and raw == actual, "whole file image")
    require(rels == [(24, 8, method)], "RELATIVE slot and pointee")


def run(d):
    build(d)
    path = d / "probe"
    lib = Image(path)
    node = Image(order.tag3.NODE, True)
    witnesses = {}
    for name, (va, size, symbol) in dict(order.METHODS, order=(order.START, 253, order.sub.REF)).items():
        witnesses[name] = order.rates.witness(node, lib, va, lib.symbol(symbol, size), size)
    outer = witnesses["order"]
    record = dict(witnesses=witnesses, linked_start=outer["linked"], linked_fields=outer["fields"])
    for image, linked in [(node, False), (lib, True)]:
        order.inspect(image, record, linked)
    names = {int(s[0], 16): s[-1] for line in subprocess.check_output(["nm", "-S", path],
             text=True).splitlines() if len(s := line.split()) == 4 and s[2] in ("t", "T")}
    result, rows, blob = [], [], b""
    seen = {}
    for parent, off, role, va in EDGES:
        caller, dest = witnesses[parent], witnesses[role]
        pc, method = caller["linked"], dest["linked"]
        raw, section = object_table(d, names[pc], off, names[method])
        field, = [r for r in caller["fields"] if r["offset"] == off]
        addr = field["symbol_va"] + field["addend"] + 4
        require(field["kind"] == 2, "linked PC32")
        (p, info, addend), = [(p, i, a) for p, i, a in lib.rela(".rela.data.rel.ro")
                           if addr <= p < addr+32]
        require((p-addr, info & 0xffffffff, lib.syms[info >> 32][4] + addend) ==
                (24, 1, method), "linked static relocation")
        body = lib.read(DATA, addr, 32)
        check(raw, body, slots(lib, addr), method)
        target = node.read(DATA, va, 32)
        dynamic = slots(node, va)
        check(body, target, dynamic, dest["target"])
        print(f'{parent} {caller["target"]:#x}+{off:#x} -> {role} {section} {addr:#x}->{method:#x}'
              f' node {va:#x}->{dest["target"]:#x} {body.hex()}')
        if va in seen:
            require(seen[va] == addr, "shared table")
            continue
        seen[va] = addr
        rels = [dict(offset=24, kind=8, width=8, addend=dest["target"])]
        metrics = compare_data(body, target, rels, {va+k: (i,a) for k,i,a in dynamic}, va)
        rows.append(dict(id=f"node115-l1-shared-builder-{va:x}", component="l1-shared",
            target="node115", label=f"OrderBuilderInfo Debug table for {role}", section=DATA,
            address=va, size=32, target_body_sha256=digest(target),
            source=dict(path=str(HERE.relative_to(ROOT)/"linked.bin"), encoding="binary",
                        offset=len(blob), length=32, body_sha256=digest(body)),
            source_kind="rustc 1.95.0 ThinLTO linked Rust vtable",
            boundary_basis="Dedicated 32-byte ET_REL section, PC32 to start, one ABS64 at +24",
            evidence=str(HERE.relative_to(ROOT)/"records.json"),
            relocations=dict(path=str(HERE.relative_to(ROOT)/"records.json"),
                             pointer=["tables", len(result), "relocations"])))
        blob += body
        result.append(dict(role=role, section=section, linked=addr, target=va, relocations=rels,
                           method_symbol=names[method], callback=dest, comparison=metrics))
    for va, wrong in [(0x64b6c40, 0x64b6c60), (0x64b6c60, 0x64b6c40)]:
        raw = lib.read(DATA, seen[va], 32)
        adjacent = node.read(DATA, wrong, 32)
        require(raw == adjacent, "control must collide before relocation")
        correct = node.relative[va+24]
        for label, data, rels in [
            ("adjacent", adjacent, slots(node, wrong)),
            ("interior", raw, [(24, 8, correct+1)]),
            ("missing", raw, []), ("extra", raw, [(0, 8, correct), (24, 8, correct)]),
            ("size", raw[:8]+bytes(8)+raw[16:], slots(node, va)),
            ("dirty-slot", raw[:31]+b'\x01', slots(node, va)),
        ]:
            try:
                check(raw, data, rels, correct)
            except ValueError as error:
                print(hex(va), label, "rejected", error)
            else:
                raise ValueError(label)
    encode = lambda obj: (json.dumps(obj, indent=2)+"\n").encode()
    files = {"linked.bin": blob, "records.json": encode(dict(sha256=order.tag3.SHA, tables=result))}
    pins = {str(HERE.relative_to(ROOT)/n): digest(v) for n,v in files.items()}
    files["candidates.json"] = encode(dict(schema_version=1, windows=[], data_windows=rows,
                                           evidence_sha256=pins))
    for name, data in files.items():
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name+" drift")
    print(order.tag3.SHA, len(result), "tables", len(blob), "file bytes")


with tempfile.TemporaryDirectory(dir=ROOT/"work") as temp:
    run(Path(temp))
