"""Check linked operands of the 57 rebuilt Foundation map windows against the #115 ELF."""
import csv
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
PACKET = ROOT / "research/work-items/RE-012-node115-wave20-fp-base-node-forks-census"
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from byte_progress import compare
from freeze_snapshot_115 import read_va, relative_relocations


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_object():
    census = runpy.run_path(str(PACKET / "census.py"))
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)
        object_file = path / "foundation_l1_map.o"
        subprocess.run([*census["RUSTC"], "-o", object_file, census["HARNESS_SRC"].relative_to(ROOT)],
                       cwd=ROOT, check=True)
        obj = object_file.read_bytes()
        meta, = json.loads(subprocess.check_output(
            ["llvm-readobj", "--elf-output-style=JSON", "--relocations", "--expand-relocs",
             "--symbols", path / "foundation_l1_map.o"]))
    secs = sections(obj)
    payload = {s["name"]: obj[s["offset"]:s["offset"] + s["size"]]
               for s in secs if s["type"] != 8}
    relocs = {secs[s["SectionIndex"]]["name"].removeprefix(".rela"):
              [r["Relocation"] for r in s["Relocs"]] for s in meta["Relocations"]}
    symbols = [s["Symbol"] for s in meta["Symbols"]]
    return census, payload, relocs, symbols


def mask(row):
    return dict(kind=row["Type"]["Value"], width=4, offset=row["Offset"],
                addend=struct.unpack("<q", struct.pack("<Q", row["Addend"]))[0])


def main():
    census, payload, relocs, symbols = load_object()
    image, secs, _ = census["load_target"]()
    fdes = census["text_fdes"](image)
    locations = census["l1_map_locations"](image, secs)
    links = relative_relocations(image)
    sym_by_name = {s["Name"]["Name"]: s for s in symbols if s["Type"]["Name"] == "Function"}
    registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    labels = {w["start"]: w["label"] for w in registry["windows"] if w["target"] == "node115"}
    sections_by_name = {s["name"]: s for s in secs}
    rows = json.loads((PACKET / "windows.json").read_bytes())["records"]
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(["root", "field", "kind", "source_symbol", "operand_va", "linked_target",
                     "observation", "source_size", "target_fde_size", "detail"])
    for root in rows:
        entry = root["start"]
        fn = sym_by_name[root["compiled_symbol"]]
        section = fn["Section"]["Name"]
        source = payload[section]
        require(fn["Value"] == 0 and fn["Size"] == len(source) == root["size"], "root extent")
        require(hashlib.sha256(source).hexdigest() == root["source_body_sha256"], "root digest")
        root_relocs = relocs[section]
        require([mask(r) for r in root_relocs] == root["relocations"], "object relocation list")
        target = read_va(image, entry, root["size"])
        require(compare(source, target, root["relocations"])["relocation_qualified"], "root body")
        for r in root_relocs:
            spec = mask(r)
            pos, kind = spec["offset"], spec["kind"]
            require(spec["addend"] == -4, "nonstandard addend")
            operand = entry + pos + 4 + struct.unpack_from("<i", target, pos)[0]
            sym = symbols[r["Symbol"]["Value"]]
            name = r["Symbol"]["Name"]
            src_sec = sym["Section"]["Name"]
            require(sym["Name"]["Name"] == name or (sym["Type"]["Name"] == "Section"
                    and src_sec == name), "symbol identity")
            dest = links[operand] if kind == 9 else operand
            target_len = fdes[dest] - dest if dest in fdes else ""
            source_len = ""
            detail = "-"
            if kind == 4 and not (dest in fdes and src_sec.startswith(".text")):
                dest_section, = (s["name"] for s in secs if s["address"] <= dest < s["address"] + s["size"]
                                 and s["flags"] & 2)
                require(dest_section == ".plt" and src_sec == "Undefined", "direct external reference")
                stub = read_va(image, dest, 6)
                require(stub[:2] == b"\xff\x25", "PLT stub")
                slot = dest + 6 + struct.unpack_from("<i", stub, 2)[0]
                reloc = sections_by_name[".rela.plt"]
                entries = read_va(image, reloc["address"], reloc["size"])
                info, = (i for address, i, addend in struct.iter_unpack("<QQq", entries)
                         if address == slot and addend == 0 and i & 0xffffffff == 7)
                symbol_va = sections_by_name[".dynsym"]["address"] + (info >> 32) * 24
                name_offset, = struct.unpack("<I", read_va(image, symbol_va, 4))
                sym_name = read_va(image, sections_by_name[".dynstr"]["address"] + name_offset,
                                   len(name) + 1)
                require(sym_name == name.encode() + b"\x00", "dynamic symbol differs")
                observation = "PLT dynamic symbol agrees"
                detail = f"JUMP_SLOT {slot:#x}"
            elif kind == 4:
                helper = payload[src_sec]
                require(sym["Value"] == 0, "helper offset")
                source_len = len(helper)
                observation = "helper extent differs"
                if source_len == target_len:
                    result = compare(helper, read_va(image, dest, target_len),
                                     [mask(h) for h in relocs.get(src_sec, [])])
                    observation = ("helper matches outside relocation fields" if result["relocation_qualified"]
                                   else "helper differs outside relocation fields")
                    detail = (f"{result['raw_equal_bytes']} raw equal, "
                              f"{result['relocation_bytes']} relocation field bytes, "
                              f"{len(result['non_relocation_difference_offsets'])} other differences")
            elif kind == 9:
                require(dest in fdes, "GOT binding misses FDE start")
                require(labels[dest] == "rustc 1.95.0 " + name, "core source and registry symbol")
                observation = "GOT bound to registered core symbol"
            elif kind == 2 and src_sec.startswith(".rodata"):
                literal = payload[src_sec]
                require(sym["Value"] == 0, "literal offset")
                source_len = len(literal)
                observation = ("literal equal" if read_va(image, dest, source_len) == literal
                               else "literal differs")
            elif kind == 2 and dest in locations:
                raw = payload[src_sec]
                require(len(raw) == 24 and sym["Value"] == 0, "source location layout")
                pointer, = relocs[src_sec]
                file_sec = symbols[pointer["Symbol"]["Value"]]["Section"]["Name"]
                _, length, line, column = struct.unpack("<QQII", raw)
                path = payload[file_sec][pointer["Addend"]:pointer["Addend"] + length].decode()
                require(pointer["Offset"] == 0 and pointer["Type"]["Value"] == 1
                        and len(path.encode()) == length, "source location path")
                source_len = len(raw)
                detail = f"{path}:{line}:{column} -> {locations[dest]}"
                observation = "source and target locations"
            else:
                observation = "linked data contents unverified"
            writer.writerow([hex(entry), hex(entry + pos), kind, name, hex(operand), hex(dest),
                             observation, source_len, target_len, detail])


if __name__ == "__main__":
    main()
