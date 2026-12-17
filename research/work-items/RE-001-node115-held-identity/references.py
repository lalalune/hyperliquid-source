"""Validate instruction and relocation boundaries for the existing lock-id file-reference candidates."""
import collections
import csv
import io
from pathlib import Path
import runpy
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP

from compare import HERE, ROOT, DIGEST, sha, read_va, relative_relocations, require, fde_extents

PATH = "base/src/lock_id.rs"


def run():
    whole = runpy.run_path(str(HERE.parent/"RE-001-node115-foundation-closure/verify.py"))
    image = (ROOT/whole["TARGET_REL"]).read_bytes()
    require(sha(image) == DIGEST, "node digest")
    inventory = whole["scan_binary"](image)
    _, fs, _ = fde_extents(image)
    frames = {f["start"]: f for f in fs if f["section"] == ".text"}
    links = relative_relocations(image)
    dec = Cs(CS_ARCH_X86, CS_MODE_64)
    dec.detail = True
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter="\t", lineterminator="\n")
    writer.writerow(["fde_start", "fde_end", "location_refs (insn@descriptor=line:column)", "registration_calls"])
    counts = collections.Counter()
    for start in sorted(inventory["file_to_fdes"][PATH]):
        end = frames[start]["end"]
        require(end == inventory["fdes"][start], "stale index extent")
        body = read_va(image, start, end-start)
        refs, sites, lines = [], [], []
        insns = list(dec.disasm(body, start))
        require(sum(i.size for i in insns) == len(body), "incomplete decode")
        for i in insns:
            for op in i.operands:
                if op.type != X86_OP_MEM or op.mem.base != X86_REG_RIP:
                    continue
                addr = i.address+i.size+op.mem.disp
                if i.mnemonic == "call" and addr == 0x64e0510 and links[addr] == 0x5ca0d20:
                    sites.append(hex(i.address))
                loc = inventory["locs_by_va"].get(addr)
                if i.mnemonic == "lea" and loc and loc[0] == PATH:
                    require(read_va(image, links[addr], len(PATH)) == PATH.encode(), "location path")
                    lines.append(loc[1])
                    refs.append(f"{i.address:#x}@{addr:#x}={loc[1]}:{loc[2]}")
        require(refs, "seed address without an instruction-aligned lock_id Location")
        writer.writerow([hex(start), hex(end), ",".join(refs), ",".join(sites) or "-"])
        counts[tuple(lines), len(sites)] += 1
    require(counts == {((52,),1):1, ((52,),0):1, ((101,),1):4, ((115,),0):2,
                       ((73,98,108),0):5, ((73,98,108,115),2):140}, "candidate partitions")
    return buf.getvalue()


if __name__ == "__main__":
    sys.stdout.write(run())
