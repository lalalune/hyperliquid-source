"""Independent Rust object extraction, without any #115 image or registry input."""
from pathlib import Path
import json
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-009-i3910-row-link")
from extract import label, one, require, section, sha, shortened


def capture(path):
    result = {}
    labels = ("double", "word", "byte")
    for file in sorted(path.glob("snapshot_scalars-*.snapshot_scalars*.o")):
        with file.open("rb") as f:
            elf = ELFFile(f)
            require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "x86-64 ET_REL")
            syms = elf.get_section_by_name(".symtab")
            for s in syms.iter_symbols():
                if s["st_info"]["type"] != "STT_FUNC" or s["st_size"] == 0:
                    continue
                if "8visitors" in s.name:
                    role = one(k for k in labels if k in s.name)
                    obj = section(elf, s)
                    text = one(name for _, name, k, _ in obj["fields"] if k == 2)
                    t = one(sym for sym in syms.iter_symbols() if sym.name == text)
                    off, count = t["st_value"], t["st_size"]
                    data = elf.get_section(t["st_shndx"])
                    message = data.data()[off:off+count]
                    require(data.name.startswith(".rodata") and message == b"\x0chash error: \xc0\x01\n\0", "diagnostic")
                    obj["diagnostic"] = message.hex()
                elif "42drop_in_place$LT$std..io..error..Error" in s.name:
                    role = "error"
                    obj = section(elf, s)
                elif "14write_all_cold" in s.name:
                    role = "cold"
                    code = elf.get_section(s["st_shndx"])
                    require(code.name == ".text.unlikely."+s.name and s["st_size"] == len(code.data())
                            and s["st_value"] == 0, "whole cold writer")
                    tab = elf.get_section_by_name(".rela"+code.name)
                    fields = []
                    for r in tab.iter_relocations():
                        target = syms.get_symbol(r["r_info_sym"])
                        name = target.name or elf.get_section(target["st_shndx"]).name
                        fields.append([r["r_offset"], name, r["r_info_type"], r["r_addend"]])
                    obj = dict(symbol=s.name, body=code.data().hex(), fields=fields)
                else:
                    continue
                require(role not in result, "duplicate function")
                print(file.name, sha(file.read_bytes()), s.name)
                result[role] = obj
    for role in labels:
        obj = result[role]
        require(len(obj["fields"]) == 8, "visitor RELA")
        names = [s for _, s, _, _ in obj["fields"]]
        require(names[0] == result["cold"]["symbol"] and names[4] == names[5] == ".text."+result["error"]["symbol"]
                and "Display3fmt" in names[1] and names[3].endswith("7__eprint") and
                names[6] == "_Unwind_Resume" and names[7].endswith("16panic_in_cleanup"), "visitor symbols")
    for key in ("cold", "error", *labels):
        obj = result[key]
        body = bytes.fromhex(obj["body"])
        require(all(body[o:o+4] == bytes(4) and k in (2, 4, 9) and add == -4
                    for o, _, k, add in obj["fields"]), "ET_REL field")
        # Validate full local names above. Only crate path dependent hashes change.
        obj = shortened(obj)
        if key == "cold":
            obj["fields"] = [[o, label(s).split(".llvm.")[0] if not s.startswith("anon.") else "anon",
                              k, a] for o, s, k, a in obj["fields"]]
        if key in labels:
            obj["fields"][2][1] = "diagnostic"
        result[key] = obj
        print(key, len(body), "bytes", sha(body), len(obj["fields"]), "fields")
    return result


if __name__ == "__main__":
    obj = capture(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(obj, indent=2)+"\n")
