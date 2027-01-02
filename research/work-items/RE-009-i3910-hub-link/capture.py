"""Compile the MIT storage probe and save unlinked ELF inputs. Never run a probe."""
import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require
from unwind_compare_115 import Object

HARNESS = "research/work-items/RE-009-i3910-storage-residual-rebuilds/harness/btmap/src/lib.rs"
LOCKED = "research/work-items/RE-009-i3910-a-snapshot-vectors/Cargo.toml"
FLAGS = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Ccodegen-units=16"]
SIZES = dict(bulk=1733, collector=370, vector=240, into=224, option=32, dedup=90)


def build(out, deps):
    def run(cmd):
        print("+", " ".join(cmd), flush=True)
        subprocess.run(cmd, cwd=out, check=True, env=dict(os.environ, CARGO_NET_OFFLINE="true",
                                                        CARGO_BUILD_JOBS="1"))

    run(FLAGS[:2] + ["-vV"])
    if not deps:
        run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j1",
             "--manifest-path", str(ROOT / LOCKED), "--target-dir", "build"])
        deps = out / "build/release/deps"
    jem, = deps.resolve().glob("libtikv_jemallocator-*.rlib")
    shutil.copyfile(ROOT / HARNESS, out / "lib.rs")
    shutil.copyfile(HERE / "probe.rs", out / "probe.rs")
    run(FLAGS + ["--crate-type=rlib", "--crate-name=hl_resid_btmap", "lib.rs",
                 "-o", "libhl_resid_btmap.rlib"])
    run(FLAGS + ["--crate-type=bin", "--crate-name=hub_link", "-Clto=thin", "-Csave-temps",
                 "-Clink-arg=-Wl,--threads=1", "-L", f"dependency={jem.parent}",
                 "--extern", f"tikv_jemallocator={jem}", "--extern",
                 "hl_resid_btmap=libhl_resid_btmap.rlib", "-o", "probe", "probe.rs"])


def rels(obj, section):
    table = obj.get_section_by_name(".symtab")
    entries = obj.get_section_by_name(".rela" + section.name)
    if entries:
        for rel in entries.iter_relocations():
            sym = table.get_symbol(rel["r_info_sym"])
            name = sym.name or obj.get_section(sym["st_shndx"]).name
            yield rel["r_offset"], rel["r_info_type"], rel["r_addend"], name, sym


def role(name):
    for pattern, key in (
        ("9bulk_push", "bulk"), ("DedupSortedIter", "dedup"), ("9drop_slow", "arc"),
        ("option..Option", "option"), ("vec..into_iter..IntoIter", "into"),
        ("drop_in_place$LT$alloc..vec..Vec", "vector"), ("18handle_alloc_error", "oom"),
        ("16panic_in_cleanup", "cleanup"), ("13unwrap_failed", "unwrap"),
        ("panicking5panic", "panic"),
    ):
        if pattern in name:
            return key
    return name


def literal(obj, ref):
    sec = obj.get_section(ref["st_shndx"])
    raw = sec.data()
    require(ref["st_value"] == 0 and ref["st_size"] in (0, len(raw)), "whole constant")
    if sec.name.startswith(".rodata"):
        require(raw.startswith(b"assertion failed: "), "panic text")
        return dict(raw=raw.hex(), section=".rodata")
    ptr, length, line, column = struct.unpack("<QQII", raw)
    (off, kind, addend, name, sym), = rels(obj, sec)
    require((ptr, off, kind, addend) == (0, 0, 1, 0), "Location pointer")
    start = sym["st_value"]
    path = obj.get_section(sym["st_shndx"]).data()[start:start + length + 1]
    require(path.endswith(b"/library/alloc/src/collections/btree/node.rs\0"), "Location file")
    return dict(raw=raw.hex(), section=".data.rel.ro", path=path.hex(), line=line, column=column,
                pointer=dict(offset=off, kind=kind, addend=addend, symbol=name))


def frame(obj, sym):
    eh = obj.get_section_by_name(".eh_frame")
    raw = eh.data()
    fields = list(rels(obj, eh))
    text = obj.get_section(sym["st_shndx"])
    start, = [o - 8 for o, _, _, name, _ in fields if name == text.name]
    cie = start + 4 - struct.unpack_from("<I", raw, start + 4)[0]
    lsda = obj.get_section_by_name(".gcc_except_table." + sym.name)
    require(not list(rels(obj, lsda)), "unresolved LSDA")
    data = {}
    for key, pos, length, names in (("cie", cie, 32, {19: "DW.ref.rust_eh_personality"}),
                                    ("fde", start, 84, {8: text.name, 17: lsda.name})):
        require(struct.unpack_from("<I", raw, pos)[0] + 4 == length, "unwind extent")
        rows = [dict(offset=o-pos, kind=k, addend=a, symbol=n)
                for o, k, a, n, _ in fields if pos <= o < pos + length]
        require([(r["offset"], r["kind"], r["addend"], r["symbol"]) for r in rows] ==
                [(o, 2, 0, name) for o, name in names.items()], "unwind fields")
        data[key] = dict(offset=pos, raw=raw[pos:pos + length].hex(), fields=rows)
    ptr = obj.get_section_by_name(".data.DW.ref.rust_eh_personality")
    (off, kind, add, name, _), = rels(obj, ptr)
    require((off, kind, add, name) == (0, 1, 0, "rust_eh_personality"), "personality")
    parsed = Object(obj.stream.getvalue()).frame(sym["st_shndx"], 0)
    require(len(lsda.data()) == 88 and parsed["lsda"] + bytes(3) == lsda.data(), "complete LSDA")
    data.update(lsda=lsda.data().hex(), sites=parsed["sites"], personality=name)
    return data


def capture(folder):
    symbols = {}
    for path in sorted(folder.glob("probe.libhl_resid_btmap.*.o")):
        obj = ELFFile(BytesIO(path.read_bytes()))
        require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "object format")
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and type(sym["st_shndx"]) is int:
                symbols[sym.name] = obj, sym
    selected = {}
    for name, (obj, sym) in symbols.items():
        key = role(name)
        if "btree..map..BTreeMap" in name and "9from_iter" in name:
            key = "collector"
        if key in SIZES and sym["st_size"] == SIZES[key] and ".llvm." not in name:
            require(key not in selected, "duplicate probe definition")
            selected[key] = obj, sym
    require(selected.keys() == SIZES.keys(), "missing probe definition")
    records, constants = {}, {}
    for key in SIZES:
        obj, sym = selected[key]
        sec = obj.get_section(sym["st_shndx"])
        require(sym["st_value"] == 0 and len(sec.data()) == SIZES[key], "complete STT_FUNC")
        fields = []
        for off, kind, add, name, ref in rels(obj, sec):
            require(kind in (2, 4, 9) and add == -4 and sec.data()[off:off+4] == bytes(4),
                    "ordinary PC-relative field")
            dest = role(name)
            if kind == 2:
                require(key == "bulk", "data reference")
                dest = f"data{off}"
                constants[dest] = literal(obj, ref)
            if dest in ("bulk", "option", "dedup", "into", "vector"):
                require(name.removeprefix(".text.").split(".llvm.")[0] == selected[dest][1].name,
                        "helper symbol")
            fields.append(dict(offset=off, width=4, kind=kind, addend=add, symbol=name, role=dest))
        records[key] = dict(symbol=sym.name, raw=sec.data().hex(), fields=fields)
        print(key, len(sec.data()), "bytes", len(fields), "fields", digest(sec.data()))
    return dict(harness=HARNESS, harness_sha256=digest((ROOT / HARNESS).read_bytes()),
                probe_sha256=digest((HERE / "probe.rs").read_bytes()), templates=records,
                constants=constants, frame=frame(*selected["bulk"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--deps", type=Path, help="existing locked release/deps from snapshot-vectors")
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        build(Path(tmp), args.deps)
        body = json.dumps(capture(Path(tmp)), indent=2).encode() + b"\n"
    out = HERE / "compiler.json"
    if args.record:
        out.write_bytes(body)
    require(out.read_bytes() == body, "compiler packet drift")
    print(out.name, digest(body))
