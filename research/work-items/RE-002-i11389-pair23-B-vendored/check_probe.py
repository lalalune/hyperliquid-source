"""Extract complete post-ThinLTO symbols and compare against three node #115 FDEs."""
import csv
import json
import mmap
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

from audit import DIGEST, NODE, FDE, HERE, INDEX_HASH, check, compare, digest

SIZES = {0x4ed3490:441, 0x4ecf350:436, 0x5963650:233}
MARKERS = {
    "3": [("SeqMapy", "StringAyj4_", 0x4ed3490), ("SeqMapy","6Record",0x4ed3490),
          ("RawVecInner", "finish_grow", 0x5963650)],
    "5": [("RawTablej","Clone5clone",0x4ecf350), ("RawVecInner","finish_grow",0x5963650)],
}


def extract(build):
    paths = sorted((build/"x86_64-unknown-linux-gnu/release/deps").glob("clone72-*.clone72.*.rcgu.o"))
    out = {}
    for p in paths:
        prefix = p.name.split(".")[0]
        units = str(sum(q.name.split(".")[0] == prefix for q in paths))
        if units not in MARKERS:
            continue
        with p.open("rb") as fp:
            elf = ELFFile(fp)
            check(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "object format")
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or sym["st_size"] == 0:
                    continue
                for one,two,va in MARKERS[units]:
                    if not (one in sym.name and two in sym.name):
                        continue
                    sec = elf.get_section(sym["st_shndx"])
                    code = sec.data()
                    check(sym["st_value"] == 0 and sym["st_size"] == len(code), "incomplete symbol")
                    rs = elf.get_section_by_name(".rela"+sec.name)
                    rels = []
                    for r in rs.iter_relocations():
                        name = syms.get_symbol(r["r_info_sym"])
                        symbol = name.name or elf.get_section(name["st_shndx"]).name
                        rels.append(dict(offset=r["r_offset"],kind=r["r_info_type"],
                                         addend=r["r_addend"],symbol=symbol))
                    key = units+"-"+two
                    check(key not in out, key)
                    out[key] = dict(symbol=sym.name,va=hex(va),bytes=code.hex(),sha256=digest(code),
                                    length=len(code),relocations=rels)
    return dict(sorted(out.items()))


def replay(records):
    check(digest(FDE.read_bytes()) == INDEX_HASH, "FDE index")
    with FDE.open() as f:
        bounds = {int(r["start_va"],16):int(r["size"]) for r in csv.DictReader(f,delimiter="\t")
                  if r["section"] == ".text" and int(r["start_va"],16) in SIZES}
    check(bounds == SIZES, "target extents")
    check(set(records) == {n+"-"+k for n,marks in MARKERS.items() for _,k,_ in marks}, "record set")
    with NODE.open("rb") as fp, mmap.mmap(fp.fileno(),0,access=mmap.ACCESS_READ) as node:
        check(digest(node) == DIGEST, "node #115")
        text = ELFFile(fp).get_section_by_name(".text")
        delta = text["sh_offset"] - text["sh_addr"]
        print("target",DIGEST)
        for key,r in records.items():
            va = int(r["va"],16)
            t = node[va+delta:va+delta+bounds[va]]
            r["target_body_sha256"] = digest(t)
            b = bytes.fromhex(r["bytes"])
            check(len(b) == r["length"] and digest(b) == r["sha256"], key)
            if len(t) != len(b):
                check(key == "3-6Record" and len(b) == 637, "unexpected extent")
                r["status"] = "extent-mismatch"
                print(key,hex(va),"source",len(b),"target",len(t),"no aligned comparison")
                continue
            result = compare(b,t,r["relocations"])
            offsets = [275,279,280] if key == "3-StringAyj4_" else []
            check(result["non_relocation_difference_offsets"] == offsets, key)
            r["comparison"] = result
            r["target_references"] = [hex(va+v["offset"]+4+struct.unpack_from("<i",t,v["offset"])[0])
                                 for v in r["relocations"]]
            if offsets:
                check([r["target_references"][i] for i in [2,3,4,5,9]] ==
                      ["0x4ecf350","0x5b54a80","0x5963650","0x5963650","0x4e4f3e0"], "callee map")
            check(compare(bytes([b[0]^1])+b[1:], t, r["relocations"])["non_relocation_difference_offsets"]
                  == [0,*offsets], "corruption control")
            print(key,hex(va),result["raw_equal_bytes"],"/",len(t),"raw, fixed differences",offsets)
    return json.dumps(dict(target=DIGEST,records=records),separators=(",",":"))+"\n"


if __name__ == "__main__":
    target = HERE/"probe.json"
    if len(sys.argv) == 4 and sys.argv[1] == "--write":
        first,second = (extract(Path(p)) for p in sys.argv[2:])
        check(first == second, "repeated builds differ")
        target.write_text(replay(first))
        print("two independent object builds identical for selected symbols")
    else:
        check(len(sys.argv) in (1,2), "expected object directory or no arguments")
        stored = target.read_text()
        rows = extract(Path(sys.argv[1])) if len(sys.argv) == 2 else json.loads(stored)["records"]
        check(replay(rows) == stored, "probe drift")
    print(target.name,digest(target.read_bytes()))
