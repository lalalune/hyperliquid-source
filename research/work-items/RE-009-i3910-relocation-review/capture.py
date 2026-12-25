#!/usr/bin/env python3
"""Read unlinked code sections and their original ELF64 RELA operands from fresh harnesses."""
from hashlib import sha256
from pathlib import Path
from elftools.elf.elffile import ELFFile
import io
import json
import re
import runpy
import subprocess
import sys

BASE = Path("research/work-items")


def digest(data):
    return sha256(data).hexdigest()


def section_name(s):
    return re.sub(r"17h[0-9a-f]{16}E", "E", re.sub(r"\.llvm\.\d+$", "", s))


def anchor_specs(name):
    if name in ("literals", "literal-control"):
        out = {"0x2d4a4d0": (25, "fp_expecting_len_22", None),
               "0x5b093f0": (25, "fp_expecting_len_22", None)}
        if name == "literals":
            out.update({"0x27731f0": (25, "exp_173_struct_variant_filesnapshotrequest_l4snapshots", None),
                        "0x38dba40": (25, "exp_040_struct_dbaccountinfo", None)})
        return out
    if name == "shell":
        return {"0x15024a0": (561, "2fu19write_bytes_to_file", None),
                "0x15028f0": (648, "2fu21copy_dir_with_options", None),
                "0x1505a50": (281, "2fu5touch", None),
                "0x1535fd0": (1614, "5Shell10wait_inner", None)}
    if name == "pair":
        return {"0x57c42d0": (322, "14EvmDirectories7acquire", None),
                "0x57c4420": (508, "3hub7new_hub", None)}
    if name == "display":
        return {"0x16940b0": (297, "ReaderError", None)}
    records = BASE / f"RE-009-node115-{name}-logic-byte-matches/records.json"
    return {w["start_va"]: (w["size"], section_name(w["compiled_section"]), w)
            for w in json.loads(records.read_bytes())["windows"] if w["component"] == "storage"}


def fields(elf, sec):
    rels = elf.get_section_by_name(".rela" + sec.name)
    syms = elf.get_section(rels["sh_link"])
    rows = []
    for r in rels.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        idx = sym["st_shndx"]
        label = sym.name or elf.get_section(idx).name
        rows.append([r["r_offset"], r["r_info_type"], r["r_addend"], label])
    return sorted(rows)


def collect(name):
    specs = anchor_specs(name)
    if name in ("literals", "literal-control", "shell"):
        paths = sorted(Path(name).glob("*.o"))
    elif name == "display":
        paths = [Path("display/reader.o")]
    else:
        folder = Path("target" if name == "pair" else "logic") / "release/deps"
        paths = sorted(folder.glob("*.o"))
    out = {}
    for path in paths:
        raw = path.read_bytes()
        if not any(needle.encode() in raw for size, needle, w in specs.values()):
            # Crate disambiguators removed only for the two logic bundles.
            if name in ("pair", "display", "literals", "literal-control", "shell"):
                continue
        if raw[:4] != b"\x7fELF":
            continue
        elf = ELFFile(io.BytesIO(raw))
        assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
        for sec in elf.iter_sections():
            if not sec.name.startswith(".text."):
                continue
            for va, (size, needle, w) in specs.items():
                if sec["sh_size"] != size or needle not in section_name(sec.name):
                    continue
                b = sec.data()
                relas = fields(elf, sec)
                assert all(b[o:o+4] == bytes(4) for o, *_ in relas)
                if w is not None:
                    assert digest(b) == w["compiled_sha256"]
                    assert [i for o, *_ in relas for i in range(o, o+4)] == w["relocation_offsets"]
                row = dict(section=sec.name, object=path.name, object_sha256=digest(raw),
                           compiler_sha256=digest(b), body=b.hex(), fields=relas)
                if name == "shell":
                    syms = elf.get_section_by_name(".symtab")
                    literals = {}
                    for rr in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                        sym = syms.get_symbol(rr["r_info_sym"])
                        if sym["st_info"]["type"] == "STT_SECTION":
                            data = elf.get_section(sym["st_shndx"])
                            if data.name.startswith(".rodata"):
                                literals[str(rr["r_offset"])] = data.data().hex()
                    row["sections"] = literals
                if va == "0x16940b0":
                    syms = elf.get_section_by_name(".symtab")
                    literals = {}
                    for rr in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
                        off = rr["r_offset"]
                        if off in (14, 61, 115, 169, 223, 277):
                            sym = syms.get_symbol(rr["r_info_sym"])
                            data = elf.get_section(sym["st_shndx"])
                            assert rr["r_addend"] == -4
                            if off == 14:
                                table = fields(elf, data)
                                assert len(table) == 5
                                row["arms"] = [addend-i for i, _, addend, _ in table]
                            else:
                                pos = sym["st_value"]
                                literals[str(off)] = data.data()[pos:pos + sym["st_size"]].hex()
                    assert len(literals) == 5
                    row["literals"] = literals
                if name in ("literals", "literal-control"):
                    rr, = elf.get_section_by_name(".rela" + sec.name).iter_relocations()
                    syms = elf.get_section_by_name(".symtab")
                    symbol = syms.get_symbol(rr["r_info_sym"])
                    data = elf.get_section(symbol["st_shndx"]).data()
                    assert rr["r_addend"] == -4 and symbol["st_value"] == 0
                    row["literal"] = data.decode("ascii")
                assert va not in out, (va, out[va]["object"], path.name)
                out[va] = row
                print(name, va, len(b), len(relas), digest(b), sec.name)
    assert out.keys() == specs.keys(), (out.keys(), specs.keys())
    Path(name + ".json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n")


def build(name):
    if name == "display":
        folder = Path("display").resolve()
        folder.mkdir(exist_ok=True)
        runpy.run_path(str(BASE / "RE-009-node115-close23-storage-proof/verify.py"))["build"](folder)
    elif name != "pair":
        path = BASE / f"RE-009-node115-{name}-logic-byte-matches/verify.py"
        compile_unit = runpy.run_path(str(path))["compile_thinlto_jemalloc"]
        try:
            compiled, version = compile_unit(Path("logic").resolve())
        except subprocess.CalledProcessError as exc:
            print(exc.stderr.decode())
            raise
        print("compiler", version, "compiled sections", len(compiled))


if __name__ == "__main__":
    name = sys.argv[1]
    if "--extract-only" not in sys.argv:
        build(name)
    collect(name)
