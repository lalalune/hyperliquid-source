"""Negative control. Same Rust with a different code generation split."""
import argparse
import io
import json
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

from callbacks import demangle
from verify import HERE, SHA, Node, check, sha


def extract(folder):
    hits = []
    for path in sorted(folder.glob("prod.prod.*.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if obj.get_section_by_name(".text.check"):
            hits.append(obj)
    obj, = hits
    syms = obj.get_section_by_name(".symtab")
    sym, = syms.get_symbol_by_name("check")
    body = obj.get_section_by_name(".text.check").data()
    check(sym["st_value"]==0 and sym["st_size"]==len(body),"symbol")
    fields = []
    for ref in obj.get_section_by_name(".rela.text.check").iter_relocations():
        dest = syms.get_symbol(ref["r_info_sym"])
        label = dest.name or obj.get_section(dest["st_shndx"]).name
        label = "Location" if label.startswith((".data.rel.ro.","anon.")) else demangle(label.removeprefix(".text."))
        fields.append((ref["r_offset"],ref["r_info_type"],ref["r_addend"],label))
    return dict(body=body.hex(),fields=fields)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build",type=Path)
    parser.add_argument("--write",action="store_true")
    args = parser.parse_args()
    path = HERE/"central.json"
    check(not args.write or args.build,"write needs compiler output")
    source = extract(args.build) if args.build else json.loads(path.read_text())["object"]
    raw = bytes.fromhex(source["body"])
    check(len(raw)==2012,"central control length")
    print(HERE.name,SHA)
    print("compiled check",len(raw),sha(raw))
    print("relocations",json.dumps(source["fields"]))
    node = Node()
    dis = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    other = []
    for start in (0x24261d0,0x24269b0):
        check(node.fdes[start]["end"]==start+2012,"FDE")
        body = node.read(start,2012)
        first = next(i for i,(a,b) in enumerate(zip(raw,body)) if a!=b)
        check(first==13 and body[first]==0x78 and raw[first]==0x68,"frame mismatch")
        check(first<min(row[0] for row in source["fields"]),"non-relocation")
        equal = sum(a==b for a,b in zip(raw,body))
        print(f"{start:#x} raw equal {equal}/{len(body)}. First difference +{first:#x}",
              f"target {body[first]:#x} compiled {raw[first]:#x}")
        report = []
        for candidate in (body,raw):
            inst = list(dis.disasm(candidate,0))
            check(inst[-1].address+inst[-1].size==len(candidate),"decode")
            report.append([f"{i.address:#x} {i.mnemonic} {i.op_str}" for i in inst[:12]])
            print(" | ".join(report[-1]))
        other.append(dict(start=start,target_sha256=sha(body),first=first,raw_equal=equal))
    data = json.dumps(dict(node=SHA,object=source,comparison=other),indent=2)+"\n"
    if args.write:
        path.write_text(data)
    check(data==path.read_text(),"negative record drift")
    print(path.name,sha(data.encode()))


if __name__=="__main__":
    main()
