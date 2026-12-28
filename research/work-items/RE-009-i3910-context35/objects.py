"""Extract compiler sections and their ELF references. No node or old evidence input."""
from pathlib import Path
import json
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-009-i3910-row-link")
from extract import one, require, section, sha


def rels(elf, name):
    rel = elf.get_section_by_name(".rela"+name)
    tab = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        s = tab.get_symbol(r["r_info_sym"])
        require(s["st_value"] == 0, "nonzero symbol offset")
        yield (r["r_offset"], s.name or elf.get_section(s["st_shndx"]).name, r["r_info_type"], r["r_addend"])


def raw(elf, name):
    return elf.get_section_by_name(name).data()


def diagnostic(elf, obj):
    names = {off: sym for off, sym, _, _ in obj["fields"]}
    switch, msg, where = [names[i] for i in (28, 441, 448)]
    require(switch == ".rodata."+obj["symbol"] and raw(elf, switch) == bytes(16), "switch section")
    labels = []
    for off, key, kind, add in rels(elf, switch):
        require(off == 4*len(labels) and key == ".text."+obj["symbol"] and kind == 2, "switch edge")
        labels.append(add-off)
    require(len(labels) == 4, "switch arity")
    off, name, kind, add = one(rels(elf, where))
    require((off, kind) == (0, 1) and add >= 0, "Location reference")
    ptr, n, line, col = struct.unpack("<QQII", raw(elf, where))
    s = raw(elf, name)[add:add+n]
    require(not ptr and len(s) == n and s.endswith(b"/std/src/sys/sync/once/futex.rs"), "Once location")
    return dict(labels=labels, message=raw(elf, msg).hex(), path=s.decode(), line=line, column=col)


def capture(deps):
    result = {}
    for i in (11, 9):
        file = one(deps.glob(f"alt_evm_decode_bin-*.alt_evm_decode-*.alt_evm_decode.*-cgu.{i:02}.rcgu.o.rcgu.o"))
        print(file.name, sha(file.read_bytes()))
        with file.open("rb") as h:
            elf = ELFFile(h)
            require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object format")
            funcs = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and "drop_in_place" in s.name]
            if i == 11:
                sym = one(s for s in funcs if "17TransactionSigned" in s.name and s["st_size"] == 748)
                root = section(elf, sym)
                result["transaction"] = root
                result["diagnostic"] = diagnostic(elf, root)
                names = {o: s for o, s, k, _ in root["fields"] if k == 4}
                for label, off, size in (("4844", 240, 178), ("7702", 406, 182)):
                    child = one(s for s in funcs if s.name == names[off])
                    text = ".text."+child.name
                    code = raw(elf, text)
                    require("TxEip"+label+"Wire" in child.name and child["st_size"] == len(code) == size
                            and child["st_value"] == 0 and elf.get_section(child["st_shndx"]).name == text,
                            "payload symbol")
                    fields = list(rels(elf, text))
                    require(all((s, k, d) == ("_rjem_sdallocx", 9, -4) for _, s, k, d in fields), "payload edges")
                    result[label] = dict(symbol=child.name, body=code.hex(), fields=fields)
            else:
                for label in ("vector", "timed"):
                    sym = one(s for s in funcs if "17TransactionSigned" in s.name and s["st_size"] == 194
                              and ("state4Time" in s.name) == (label == "timed"))
                    vec = section(elf, sym)
                    require([o for o, name, k, _ in vec["fields"] if k == 4 and name == root["symbol"]]
                            == [49, 145], "cross-unit normal and unwind drops")
                    result[label] = vec
    for key, obj in result.items():
        if "fields" in obj:
            code = bytes.fromhex(obj["body"])
            require(all(k in (2, 4, 9) and add == -4 and code[o:o+4] == bytes(4)
                        for o, _, k, add in obj["fields"]), key+" field geometry")
            print(key, len(code), "STT_FUNC", sha(code), "fields", len(obj["fields"]))
    print("CFI", len(root["fde"])//2, "LSDA", len(root["lsda"])//2, "jump labels", result["diagnostic"]["labels"])
    return result


if __name__ == "__main__":
    result = capture(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")
