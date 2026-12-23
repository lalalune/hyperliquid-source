"""near.py OBJECTS: the harness UserData byte-string visit_seq against #115 0x184f9e0, 0x2fd6640 and 0x4827250.

A negative result: no window is claimed. It prints, for each start, the bytes that differ outside the 4-byte relocation
fields of the object file, and disassembles the differing instructions of both sides.
"""
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = HERE.parents[2] / "artifacts/node/115/hl-node"
NAME = "8UserData"  # v0 mangling of the type in <<UserData as Deserialize>::__Visitor as Visitor>::visit_seq
STARTS = (0x184f9e0, 0x2fd6640, 0x4827250)
SIZE = 0x184fbce - 0x184f9e0  # the #115 .eh_frame FDE length; another instance over a longer iterator type is left out


def harness(objects):
    for path in sorted(Path(objects).glob("*.o")):
        elf = ELFFile(path.open("rb"))
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and NAME in s.name and "9visit_seq" in s.name and "14___FieldVisitor" not in s.name \
                    and "12TupleVisitor" not in s.name and "15SeqDeserializer" in s.name:
                section = elf.get_section(s["st_shndx"])
                body = section.data()[s["st_value"]:s["st_value"] + s["st_size"]]
                fields = set()
                rela = elf.get_section_by_name(".rela" + section.name)
                for r in rela.iter_relocations() if rela else ():
                    fields.update(range(r["r_offset"] - s["st_value"], r["r_offset"] - s["st_value"] + 4))
                yield s.name, body, fields


def main():
    node = ELFFile(NODE.open("rb"))
    text = node.get_section_by_name(".text")
    data = NODE.read_bytes()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for name, body, fields in harness(sys.argv[1]):
        if len(body) != SIZE:
            continue
        print("harness", len(body), "bytes, relocation field bytes", len(fields))
        for start in STARTS:
            at = text["sh_offset"] + start - text["sh_addr"]
            code = data[at:at + len(body)]
            diff = [i for i in range(len(body)) if body[i] != code[i] and i not in fields]
            print(f"{start:#x} raw equal {sum(a == b for a, b in zip(body, code))} differ outside relocations {len(diff)} {diff}")
        a = {i.address: i for i in md.disasm(code, 0)}
        b = {i.address: i for i in md.disasm(body, 0)}
        for off in sorted({max(x for x in a if x <= d) for d in diff}):
            print(f"  +{off:#x}  node {a[off].mnemonic} {a[off].op_str:40} harness {b[off].mnemonic} {b[off].op_str}")


if __name__ == "__main__":
    main()
