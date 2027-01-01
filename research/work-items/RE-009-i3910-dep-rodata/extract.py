"""Collect complete nonrelocated compiler inputs by consumer symbol and relocation.
Run from repository root. No node image, registered addresses or target hex is read.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile


def require(test, message):
    if not test:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def member(archive):
    entries = subprocess.check_output(["ar", "t", archive], text=True)
    name, = [s for s in entries.splitlines() if s.endswith(".o")]
    return name, subprocess.check_output(["ar", "p", archive, name])


def capture(name, blob, wanted, output):
    elf = ELFFile(io.BytesIO(blob))
    require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "compiler ELF type")
    sections = list(elf.iter_sections())
    rels = {s["sh_info"]: s for s in sections if s["sh_type"] == "SHT_RELA"}
    for ins, edges in rels.items():
        code = sections[ins]
        if not code.name.startswith(".text."):
            continue
        roles = [(key, field) for key, (part, field) in wanted.items() if part in code.name]
        if not roles:
            continue
        syms = sections[edges["sh_link"]]
        entries = {r["r_offset"]: r for r in edges.iter_relocations()}
        for key, field in roles:
            if field not in entries:
                continue
            r = entries[field]
            sym = syms.get_symbol(r["r_info_sym"])
            index = sym["st_shndx"]
            if not isinstance(index, int):
                continue
            section = sections[index]
            if not section.name.startswith(".rodata"):
                continue
            require(index not in rels and (r["r_info_type"], r["r_addend"]) == (2, -4), key)
            data = section.data()
            start = sym["st_value"]
            if key == "uppercase":
                require(section.name == ".rodata.cst16" and section["sh_entsize"] == 16 and
                        start % 16 == 0 and sym.name.startswith(".LCPI"), "packed SIMD constant")
                data = data[start:start+16]
                require(len(data) == 16, "constant extent")
            else:
                require(start == 0 and section["sh_entsize"] == 0 and
                        sym["st_size"] in (0, len(data)), "whole input section")
            require(data and key not in output, f"missing data or duplicate {key}")
            output[key] = {
                "object": name, "object_sha256": digest(blob),
                "user": code.name, "user_size": code["sh_size"], "user_sha256": digest(code.data()),
                "pc32": field, "addend": r["r_addend"], "symbol": sym.name or section.name,
                "section": section.name, "section_size": section["sh_size"], "start": start,
                "size": len(data), "hex": data.hex()
            }


def collect(probe, reads):
    result = {}
    lib = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    alloc, = sorted(lib.glob("liballoc-*.rlib"))
    capture(*member(alloc), {"uppercase": ("12to_uppercase", 0x61)}, result)
    capture("probe.o", (probe / "probe.o").read_bytes(), {
        "twice": ("7runtime4task3raw4poll", 411),
        "engine": ("14storage_inputs6encode", 107),
        "utf8": ("14storage_inputs6encode", 377),
        "once": ("14storage_inputs7release", 39),
    }, result)
    quote = "5shlex5bytes6Quoter5quote"
    capture(*member(probe / "libshlex.rlib"), {
        "nul": ("QuoteError$u20$as$u20$core..fmt..Debug", 6),
        "display": ("QuoteError$u20$as$u20$core..fmt..Display", 6),
        "mid": (quote, 1220), "unreachable": (quote, 1274),
        "empty": (quote, 1047), "suffix": (quote, 1247),
    }, result)
    if reads:
        for obj in sorted((reads / "target/release/deps").glob("db_table_delete-*.db_table_delete.*.rcgu.o")):
            capture(obj.name, obj.read_bytes(), {"options": ("10get_pinned", 245)}, result)
        for obj in sorted((reads / "contract").glob("error.error.*.rcgu.o")):
            capture(obj.name, obj.read_bytes(), {"lengths": ("6custom", 50)}, result)
    require(len(result) == (13 if reads else 11), "incomplete inputs " + str(sorted(result)))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", type=Path)
    parser.add_argument("reads", type=Path)
    parser.add_argument("--write", type=Path)
    args = parser.parse_args()
    found = collect(args.probe, args.reads)
    if args.write:
        args.write.write_text(json.dumps(found, indent=2, sort_keys=True)+"\n")
    else:
        saved = json.loads(Path(__file__).with_name("compiler.json").read_bytes())
        for key, row in found.items():
            require(row["hex"] == saved[key]["hex"] and row["pc32"] == saved[key]["pc32"], "drift " + key)
    for key, row in sorted(found.items()):
        print(key, row["object"], f'+{row["pc32"]:#x}', row["size"], digest(bytes.fromhex(row["hex"])))
