#!/usr/bin/env python3
"""RE-007 #3916: independently bind the alternate MarginTable reader."""
import io
import json
import os
from pathlib import Path
import runpy
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
# Reuse the established Cargo/rlib extractor, never its recorded object or target.
reader = runpy.run_path(str(HERE.parent / "RE-007-i3916-risk-margin-reader/verify.py"))
require, sha, output = (reader[k] for k in ("require", "sha", "output"))
ROOT = HERE.parents[2]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x4D72020, 0x4D72075
VISITOR, GOT = 0x4B79C70, 0x64E4CE8
CONVERT = 0x3896D80


def compare(body, links, target):
    require(len(body) == len(target) == END - START, "extent")
    require([r[:3] for r in links] == [(19, 4, -4), (70, 9, -4)], "RELA shape")
    require([output("c++filt", "-i", r[3]) for r in links] ==
            [reader["VISITOR_NAME"], "node115_risk_margin_reader::convert"], "symbols")
    keep = set(range(len(body)))
    for (off, _, _, _), dest in zip(links, (VISITOR, GOT)):
        require(body[off:off+4] == bytes(4), "nonzero placeholder")
        require(START + off + 4 + struct.unpack_from("<i", target, off)[0] == dest,
                "call destination")
        keep.difference_update(range(off, off+4))
    require(all(body[i] == target[i] for i in keep), "instruction difference")
    return len(keep)


def inspect(data):
    elf = ELFFile(io.BytesIO(data))
    ends = {f["start"]: f["end"] for f in reader["eh_frame_records"](data)[1]}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def read(section, va, size):
        sec = elf.get_section_by_name(section)
        off = va - sec["sh_addr"]
        require(0 <= off <= sec.data_size - size, "bounds")
        pos = sec["sh_offset"] + off
        return data[pos:pos+size]

    ins = {}
    for start, end in [(0x49C3770, 0x49C427F), (START, END),
                       (VISITOR, 0x4B7B70D), (CONVERT, 0x3896EBB)]:
        require(ends[start] == end, "FDE")
        block = list(md.disasm(read(".text", start, end-start), start))
        require(sum(i.size for i in block) == end-start, "partial decode")
        print("FDE", hex(start), hex(end), len(block), "instructions")
        ins.update((i.address, i) for i in block)

    for addr, i in ins.items():
        if (START <= addr < END or addr in (0x49C3ED0, 0x4B7A5E7, 0x4B7AFC7,
                0x4B7A2CA, 0x4B7A2CE, 0x4B7A577) or 0x4B7A4FE <= addr <= 0x4B7A515):
            print(hex(addr), i.bytes.hex(), i.mnemonic, *([i.op_str] if i.op_str else []))

    for site, op, dest in [(0x49C3ED0, "call", START), (START+18, "call", VISITOR),
                           (START+27, "jno", START+62), (START+60, "jmp", START+74),
                           (0x4B7A2CE, "je", 0x4B7A4FE), (0x4B7A513, "je", 0x4B7A577)]:
        i = ins[site]
        require(i.mnemonic == op and i.operands[0].imm == dest and dest in ins, "CFG")
    for site, op, dest in [(START+68, "call", GOT), (0x4B7A502, "pcmpeqb", 0x456030),
                           (0x4B7A5E7, "lea", 0x6499B08), (0x4B7AFC7, "lea", 0x6499B08)]:
        i = ins[site]
        require(i.mnemonic == op and i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
                and site+i.size+i.disp == dest, "RIP reference")
    slots = {GOT: CONVERT, 0x6499B08: 0x910A10}
    relas = struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
    require(sorted(r for r in relas if r[0] in slots) ==
            sorted((k, 8, v) for k, v in slots.items()), "RELATIVE")
    read(".got", GOT, 8)
    label = read(".rodata", slots[0x6499B08], 39)
    key = read(".rodata", 0x456030, 16)
    require(label == b"struct MarginTableSerde with 3 elements" and
            read(".data.rel.ro", 0x6499B10, 8) == struct.pack("<Q", len(label)), "label")
    require(key == b"collateral_token" and ins[0x4B7A2CA].op_str == "rcx, 0x10"
            and ins[0x4B7A50E].op_str == "eax, 0xffff", "key mask")
    print("RELATIVE", {hex(k): hex(v) for k, v in slots.items()}, label, key)
    return read(".text", START, END-START)


def main():
    os.environ["CARGO_BUILD_JOBS"] = "2"
    (ROOT / "work").mkdir(exist_ok=True)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == DIGEST, "node digest")
    print(HERE.name, DIGEST, output("rustc", "+1.95.0", "-V"))
    print("Python", sys.version.split()[0], "capstone", capstone.__version__,
          "pyelftools", elftools.__version__, output("ar", "--version").splitlines()[0])
    target = inspect(data)
    first = reader["build"]()
    require(first == reader["build"](), "clean rebuild")
    symbol, body, links = first
    count = compare(body, links, target)
    for off in [19, 70, 27]:
        corrupt = bytearray(target)
        corrupt[off] ^= 1
        try:
            compare(body, links, corrupt)
        except ValueError as exc:
            print("rejected target bit flip", off, str(exc))
        else:
            raise ValueError("accepted mutation")
    record = dict(component="risk", target_sha256=DIGEST, start=START, end=END,
                  symbol=output("c++filt", "-i", symbol), source_sha256=sha(body), target_body_sha256=sha(target),
                  raw_equal=sum(x == y for x, y in zip(body, target)), non_relocation_equal=count,
                  differing_offsets=[i for i in range(len(body)) if body[i] != target[i]],
                  relocations=[dict(offset=o, width=4, kind=k, addend=a) for o,k,a,_ in links],
                  bindings=[dict(symbol=output("c++filt", "-i", r[3]), target=t) for r,t in zip(links, (VISITOR, GOT))],
                  got_pointee=CONVERT)
    print("object", body.hex())
    print("target", target.hex())
    print("raw", record["raw_equal"], "/85 outside RELA", count, "/77")
    for name, content in [("reader.bin", body), ("records.json", (json.dumps(record, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, "stale " + name)


if __name__ == "__main__":
    main()
