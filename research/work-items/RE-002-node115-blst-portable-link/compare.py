"""Rebuild the portable BLST x86-64 object, CPU initializer and constant table."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARCHIVE = "c20659f9bbee16cbbd2f7393e40ab6309f5a98f76a2eb57a995ec508b72387fe"
RELA = struct.Struct("<QQq")
SYMBOL = struct.Struct("<IBBHQQ")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


class Image:
    def __init__(self, data):
        self.data = data
        self.sections = {s["name"]: s for s in sections(data)}

    def body(self, name):
        s = self.sections[name]
        require(s["type"] != 8, f"{name} has no file contents")
        return self.data[s["offset"]:s["offset"] + s["size"]]

    def symbols(self):
        names = self.body(".strtab")
        for off, info, visibility, section, start, size in SYMBOL.iter_unpack(self.body(".symtab")):
            name = names[off:names.index(0, off)].decode("ascii")
            yield name, start, size

    def unique_base(self, section, sample):
        body = self.body(section)
        first = body.find(sample)
        require(sample and first >= 0 and body.find(sample, first + 1) < 0,
                f"expected one {section} occurrence")
        return self.sections[section]["address"] + first


def constructor_layout(target, obj):
    source = obj.body(".text.startup")
    (offset, info, addend), = RELA.iter_unpack(obj.body(".rela.text.startup"))
    symbol = list(obj.symbols())[info >> 32][0]
    require((info & 0xffffffff, symbol, addend) == (2, "__blst_platform_cap", -4),
            "unexpected initializer relocation")
    require(source[offset - 2:offset] == b"\x89\x0d", "expected a dword store through RIP")
    init = target.sections[".init_array"]
    text = target.body(".text")
    text_base = target.sections[".text"]["address"]
    hits = []
    for slot, kind, va in RELA.iter_unpack(target.body(".rela.dyn")):
        if kind != 8 or not init["address"] <= slot < init["address"] + init["size"]:
            continue
        start = va - text_base
        if not 0 <= start <= len(text) - len(source):
            continue
        body = text[start:start + len(source)]
        if body[:offset] == source[:offset] and body[offset+4:] == source[offset+4:]:
            displacement, = struct.unpack_from("<i", body, offset)
            hits.append((slot, va, va + offset + displacement - addend))
    require(len(hits) == 1, "ambiguous initializer")
    slot, va, cap = hits[0]
    bss = target.sections[".bss"]
    require(cap % 4 == 0 and bss["address"] <= cap <= bss["address"]+bss["size"]-4,
            "initializer destination outside aligned .bss")
    return slot, va, cap


def link(scratch, ld, text, ctor, table, bss):
    script = scratch / "layout.ld"
    script.write_text(f"""
SECTIONS {{
    .rodata {table:#x} : {{ *(.rodata) }}
    .text.startup {ctor:#x} : {{ *(.text.startup) }}
    .text {text:#x} : {{ *(.text) }}
    .bss {bss:#x} : {{ *(.bss) *(COMMON) }}
    /DISCARD/ : {{ *(.eh_frame) *(.note.*) *(.init_array) *(.comment) }}
}}
""", encoding="utf-8")
    subprocess.run([ld, "-T", "layout.ld", "-o", "linked.elf", "cpuid.o", "assembly.o"],
                   cwd=scratch, check=True)
    return Image((scratch / "linked.elf").read_bytes())


def compare(args, scratch):
    target = Image((ROOT / "artifacts/node/115/hl-node").read_bytes())
    require(digest(target.data) == TARGET and digest(args.crate.read_bytes()) == ARCHIVE,
            "input digest")
    with tarfile.open(args.crate) as tar:
        tar.extractall(scratch, filter="data")
    prefix = scratch / "blst-0.3.17/blst"
    subprocess.run([args.cc, "-D__BLST_PORTABLE__", "-fPIC", "-O3", "-c",
                    prefix / "build/assembly.S", "-o", scratch / "assembly.o"], check=True)
    subprocess.run([args.cc, "-fcf-protection=full", "-fPIC", "-O3", "-c",
                    prefix / "src/cpuid.c", "-o", scratch / "cpuid.o"], check=True)
    asm = Image((scratch / "assembly.o").read_bytes())
    init = Image((scratch / "cpuid.o").read_bytes())
    slot, ctor, bss = constructor_layout(target, init)
    table = target.unique_base(".rodata", asm.body(".rodata"))
    (offset, size), = [(off, size) for name, off, size in asm.symbols() if name == "ctx_inverse_mod_384"]
    require(size == 3316 and not any(offset <= r[0] < offset + size
            for r in RELA.iter_unpack(asm.body(".rela.text"))), "text anchor extent/relocations")
    sample = asm.body(".text")[offset:offset + size]
    text = target.unique_base(".text", sample) - offset
    linked = link(scratch, args.ld, text, ctor, table, bss)
    moved_bss = link(scratch, args.ld, text, ctor, table, bss + 4)
    moved_table = link(scratch, args.ld, text, ctor, table + 64, bss)
    results = {}
    for name, section, base in [(".text", ".text", text), (".text.startup", ".text", ctor),
                                (".rodata", ".rodata", table)]:
        source = linked.body(name)
        require(linked.sections[name]["address"] == base, f"{name} linker placement")
        off = base - target.sections[section]["address"]
        captured = target.body(section)[off:off + len(source)]
        require(captured == source, f"{name} differs")
        results[name] = {"va": hex(base), "bytes": len(source), "sha256": digest(source),
                         "source_object_equal_bytes": sum(a == b for a,b in zip(captured,
                         (init if name == ".text.startup" else asm).body(name), strict=True))}
    def changed(image, section):
        return sum(a != b for a,b in zip(image.body(section),linked.body(section),strict=True))
    controls = {"moved_bss_assembly_differences": changed(moved_bss, ".text"),
                "moved_bss_ctor_differences": changed(moved_bss, ".text.startup"),
                "moved_table_assembly_differences": changed(moved_table, ".text")}
    require(all(controls.values()), "placement control failed")
    report = {"target_sha256": TARGET, "crate_sha256": ARCHIVE, "constructor_slot": hex(slot),
              "cpu_feature_word_va": hex(bss), "anchor": "ctx_inverse_mod_384",
              "assembly_text_relocations": len(asm.body(".rela.text")) // RELA.size,
              "compared_sections": results, "controls": controls}
    return json.dumps(report, indent=2, sort_keys=True) + "\n", linked.body(".text") + linked.body(".text.startup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--cc", required=True, type=lambda p: Path(p).resolve())
    parser.add_argument("--ld", required=True, type=lambda p: Path(p).resolve())
    parser.add_argument("--emit", type=Path, help="write the report and compiled code to this directory")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        report, code = compare(args, Path(tmp))
    outputs = {"linked-comparison.json": report.encode(), "linked-code.bin": code}
    if args.emit:
        args.emit.mkdir(exist_ok=True, parents=True)
    for name, data in outputs.items():
        if args.emit:
            (args.emit / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, f"stored {name} differs")
        print(f"{digest(data)}  {name}")
