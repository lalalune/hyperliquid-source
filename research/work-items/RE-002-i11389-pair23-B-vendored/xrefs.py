"""Trace direct callers, call operands and Rust source coordinates for the selected FDEs."""
from bisect import bisect_right
from collections import defaultdict
import csv
import json
import mmap
import re
import struct
import sys

from elftools.elf.elffile import ELFFile
from audit import CS, DIGEST, FDE, HERE, INDEX_HASH, NODE, check, digest, output

LARGE = {0x433e7a0,0x4345480,0x29a1290,0x2962aa0,0x54647c0,0x4326360,0x29837a0,0x5460930,
         0x151d0f0,0x2a66330,0x2b47cc0,0x2a7c890,0x16ea7c0,0x1523050,0x1762510,0x2a73f60,0x2a76af0,
         0x4320530,0x1604c90,0x5b53c40,0x2a64be0,0x430d990,0x141ff10,0x1441bc0,0x5bc6d00,0x5b54a80,0x4e4f3e0,0x4ecf350,0x5963650}
RIP = re.compile(r"\[rip ([+-]) (0x[\da-f]+|\d+)\]")


def trace(fp, data):
    elf = ELFFile(fp)
    text = elf.get_section_by_name(".text")
    addr, off, length = text["sh_addr"], text["sh_offset"], text["sh_size"]
    shift = off - addr
    with FDE.open() as f:
        ends = {int(r["start_va"],16):int(r["end_va"],16)
                for r in csv.DictReader(f, delimiter="\t") if r["section"] == ".text"}
    starts = sorted(ends)
    with (HERE/"selection.tsv").open() as f:
        targets = LARGE | {int(r["start"],16) for r in csv.DictReader(f, delimiter="\t")}
    check(targets <= set(ends), "missing FDE")
    rel = {site:value for site, kind, value in
           struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if kind == 8}
    ro, dr = [elf.get_section_by_name(s) for s in (".rodata", ".data.rel.ro")]
    rs, ds = ro["sh_addr"], dr["sh_addr"]
    paths = {}
    for site, va in rel.items():
        if not (rs <= va < rs+ro["sh_size"] and ds <= site <= ds+dr["sh_size"]-24):
            continue
        base = dr["sh_offset"] + site - ds
        size, line, col = struct.unpack_from("<QII", data, base+8)
        if 4 < size < 300 and 0 < line < 200000 and 0 < col <= 2000 and va+size <= rs+ro["sh_size"]:
            start = ro["sh_offset"] + va - rs
            name = data[start:start+size]
            if name.endswith(b".rs") and name.isascii() and b"\0" not in name:
                paths[site] = f"{name.decode().split('code_Mainnet/')[-1]}:{line}:{col}"
    # Prefilter raw E8 and E9 candidates, then require an entry-aligned instruction.
    candidates = defaultdict(dict)
    for match in re.compile(b"[\xe8\xe9]").finditer(data, off, off+length-4):
        site = match.start() - shift
        dest = site+5+struct.unpack_from("<i", data, match.start()+1)[0]
        if dest in targets:
            start = starts[bisect_right(starts,site)-1]
            if start <= site <= ends[start]-5:
                candidates[start][site] = dest
    # RIP-relative GOT calls and tail jumps are separate from rel32 sites.
    for match in re.compile(rb"\xff[\x15\x25]").finditer(data, off, off+length-5):
        site = match.start() - shift
        slot = site+6+struct.unpack_from("<i", data, match.start()+2)[0]
        if rel.get(slot) in targets:
            start = starts[bisect_right(starts,site)-1]
            if start <= site <= ends[start]-6:
                candidates[start][site] = rel[slot]
    incoming = defaultdict(list)
    indirect = defaultdict(list)
    for start in sorted(candidates):
        view = data[start+shift:ends[start]+shift]
        for site, size, mnemonic, op in CS.disasm_lite(view, start):
            if site in candidates[start] and size == 5 and mnemonic in ("call","jmp"):
                dest = candidates[start][site]
                check(int(op, 0) == dest, "branch target")
                incoming[dest].append([hex(start),hex(site),mnemonic,view[site-start:site-start+5].hex()])
            if site in candidates[start] and size == 6 and mnemonic in ("call","jmp"):
                dest = candidates[start][site]
                slot = site+6+struct.unpack_from("<i",view,site-start+2)[0]
                check(rel[slot] == dest, "GOT target")
                indirect[dest].append([hex(start),hex(site),mnemonic,hex(slot),view[site-start:site-start+6].hex()])
    result, helpers = [], []
    for start in sorted(targets):
        end = ends[start]
        view = data[start+shift:end+shift]
        locs, calls = [], []
        stop = start
        for site, size, name, op in CS.disasm_lite(view, start):
            stop = site+size
            if start in (0x4ed3490,0x5b54a80,0x4e4f3e0):
                raw = view[site-start:stop-start].hex()
                helpers.append(f"{site:#x}\t{raw}\t{name} {op}".rstrip())
            rip = RIP.search(op)
            slot = None
            if rip:
                slot = stop + (1 if rip[1]=="+" else -1)*int(rip[2],0)
                if slot in paths:
                    locs.append([hex(site),hex(slot),paths[slot]])
            if name in ("call","jmp"):
                dest = int(op,0) if op.startswith("0x") else rel.get(slot)
                if name == "jmp" and dest is not None and start <= dest < end:
                    continue
                calls.append([hex(site), name, op, hex(dest) if dest is not None else None])
        check(stop == end, f"incomplete FDE at {start:#x}, stopped {stop:#x}")
        result.append(dict(start=hex(start),end=hex(end),sha256=digest(view),
                           direct_callers=incoming[start],got_callers=indirect[start],
                           relative_slots=[hex(k) for k,v in rel.items() if v == start],
                           calls_or_external_jumps=calls,locations=locs))
    output("helpers.tsv", "va\tbytes\tinstruction\n"+"\n".join(helpers)+"\n")
    return result


def main():
    check(sys.argv[1:] in ([], ["--write"]), "expected optional --write")
    check(digest(FDE.read_bytes()) == INDEX_HASH,"FDE index")
    with NODE.open("rb") as fp, mmap.mmap(fp.fileno(),0,access=mmap.ACCESS_READ) as data:
        check(digest(data) == DIGEST, "node #115")
        result = trace(fp, data)
    print("target",DIGEST,"extents",len(result),"direct caller sites",
          sum(len(r["direct_callers"]) for r in result),"GOT callers",sum(len(r["got_callers"]) for r in result),"source locations",
          sum(len(r["locations"]) for r in result))
    output("xrefs.json",json.dumps(dict(target=DIGEST,rows=result),separators=(",",":"))+"\n")


if __name__ == "__main__":
    main()
