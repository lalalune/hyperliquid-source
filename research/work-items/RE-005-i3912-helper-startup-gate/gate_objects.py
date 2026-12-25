"""Extract only ELF functions produced by the independent gate and initializer builds."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]


def need(ok, name):
    if not ok:
        raise ValueError(name)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def name_of(symbol):
    text = subprocess.check_output(["c++filt", "-s", "rust", "-i", symbol], text=True).strip()
    return re.sub(r"\[[0-9a-f]{1,16}\]", "", text)


def rust_location(elf, target):
    # The object refers to a path, length, line and column via an absolute
    # pointer relocation. Compare the library-relative path across toolchains.
    value, n, line, column = struct.unpack("<QQII", target.data())
    rel = elf.get_section_by_name(".rela" + target.name)
    item, = list(rel.iter_relocations())
    need(value == 0 and item["r_offset"] == 0 and item["r_info_type"] == 1, "Location pointer")
    name = elf.get_section(rel["sh_link"]).get_symbol(item["r_info_sym"])
    start = name["st_value"]+item["r_addend"]
    path = elf.get_section(name["st_shndx"]).data()[start:start+n].decode()
    need("/library/" in path, "Location path")
    return f"library/{path.rsplit('/library/', 1)[1]}:{line}:{column}"


def unit(elf, symbol):
    section = elf.get_section(symbol["st_shndx"])
    start = symbol["st_value"]
    body = section.data()[start:start + symbol["st_size"]]
    need(len(body) == symbol["st_size"] and body, "empty function")
    fields = []
    for rel in elf.iter_sections():
        if rel["sh_type"] != "SHT_RELA" or rel["sh_info"] != symbol["st_shndx"]:
            continue
        symtab = elf.get_section(rel["sh_link"])
        for r in rel.iter_relocations():
            off = r["r_offset"]-start
            if not 0 <= off < len(body):
                continue
            kind = r["r_info_type"]
            need(kind in (2, 4, 9) and body[off:off+4] == bytes(4), "RELA form")
            dest = symtab.get_symbol(r["r_info_sym"])
            idx, addend = dest["st_shndx"], r["r_addend"]
            field = dict(offset=off, kind=kind, addend=addend, width=4, symbol=dest.name)
            if isinstance(idx, int):
                target = elf.get_section(idx)
                field["section"] = target.name
                if kind == 2 and target.name.startswith(".rodata."):
                    pos = dest["st_value"]+addend+4
                    field["constant"] = target.data()[pos:pos+20].hex()
                if kind == 2 and "4IterAhj14_u" in symbol.name:
                    field["location"] = rust_location(elf, target)
            fields.append(field)
    return dict(symbol=symbol.name, type=name_of(symbol.name), length=len(body), sha256=sha(body),
                fields=sorted(fields, key=lambda f:f["offset"]), code=body.hex())


def extract(base):
    roles = {"gate": ("startup", "advance", "iterator"), "initializer": ("build_set",)}
    records = {}
    for folder, selected in roles.items():
        for path in sorted((base / folder).glob("chain_probe.chain_probe.*.o")):
            with path.open("rb") as source:
                if source.read(4) != b"\x7fELF":
                    continue
                source.seek(0)
                elf = ELFFile(source)
                need(elf["e_machine"]=="EM_X86_64" and elf["e_type"]=="ET_REL", "object")
                for sym in elf.get_section_by_name(".symtab").iter_symbols():
                    if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                        continue
                    for role in selected:
                        if role == "iterator":
                            if "4IterAhj14_u" not in sym.name or "4next" not in sym.name:
                                continue
                            pretty = name_of(sym.name)
                            if not (pretty.startswith("<alloc::collections::btree::map::Iter<[u8; 20], ()> ")
                                    and pretty.endswith("::next")):
                                continue
                        elif not sym.name.endswith("chain_probe"+str(len(role))+role):
                            continue
                        need(role not in records, "conflicting compiler definitions")
                        records[role] = unit(elf, sym)
    need(set(records) == set(sum(roles.values(), ())), "incomplete compiler definitions")
    return dict(source=sha((HERE/"gate.rs").read_bytes()), functions=records,
                chain_ext=sha((REPO/"src/l1-shared/src/chain_ext.rs").read_bytes()),
                matrix_sha256=sha((base/"results.bin").read_bytes()))


def load():
    doc = json.loads((HERE/"objects.json").read_bytes())
    need(doc["source"] == sha((HERE/"gate.rs").read_bytes()), "Rust source drift")
    need(doc["chain_ext"] == sha((REPO/"src/l1-shared/src/chain_ext.rs").read_bytes()), "chain_ext drift")
    for func in doc["functions"].values():
        code = bytes.fromhex(func["code"])
        need(len(code)==func["length"] and sha(code)==func["sha256"], "object bytes")
        cursor = 0
        for f in func["fields"]:
            pos = f["offset"]
            need(pos >= cursor and f["kind"] in (2, 4, 9) and f["width"] == 4
                 and code[pos:pos+4]==bytes(4), "invalid field")
            cursor = pos+4
    return doc


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("folder", type=Path)
    args.add_argument("--write", action="store_true")
    opts = args.parse_args()
    doc = extract(opts.folder)
    contents = encode(doc)
    if opts.write:
        (HERE/"objects.json").write_bytes(contents)
    need((HERE/"objects.json").read_bytes() == contents, "compiler object drift")
    print("objects.json", len(contents), sha(contents))
    for role, row in doc["functions"].items():
        print(role, row["length"], row["sha256"], len(row["fields"]), row["type"])
    print("matrix", doc["matrix_sha256"])
