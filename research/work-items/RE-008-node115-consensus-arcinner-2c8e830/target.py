#!/usr/bin/env python3
"""Statically extract #115 FDE, CFG, LSDA and bounded caller evidence."""
import argparse
import bisect
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, sleb, uleb

VA = 0x2C8E830
END = 0x2C8E8F7
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SHA256 = "af6480449f47baff6e30d68e57bce713a8f4b47e807c0cfff3f783acfad07a60"
EXPECTED_SITES = [(48, 29, 160, 0, []), (77, 105, 0, 0, []),
                  (182, 3, 193, 1, [-1]), (185, 14, 0, 0, [])]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def action_chain(data, start, end, action):
    position = start + action - 1
    seen = set()
    filters = []
    while True:
        require(start <= position < end and position not in seen, "invalid LSDA action link")
        seen.add(position)
        value, link = sleb(data, position, end)
        require(value in (-1, 0, 1, 2), "unexpected LSDA filter")
        filters.append(value)
        step, _ = sleb(data, link, end)
        if not step:
            return filters
        position = link + step


def decode_lsda(data, position, limit):
    """Decode the typed LSDA form used by this FDE; reject other encodings."""
    require(data[position:position + 2] == b"\xff\x9b", "LSDA header")
    position += 2
    delta, position = uleb(data, position, limit)
    type_base = position + delta
    require(type_base <= limit and type_base % 4 == 0, "LSDA type base")
    require(data[position] == 1, "LSDA call-site encoding")
    length, position = uleb(data, position + 1, limit)
    end = position + length
    require(end <= type_base, "LSDA call-site bounds")
    sites = []
    while position < end:
        start, position = uleb(data, position, end)
        size, position = uleb(data, position, end)
        pad, position = uleb(data, position, end)
        action, position = uleb(data, position, end)
        filters = action_chain(data, end, type_base, action) if action else []
        sites.append((start, size, pad, action, filters))
    require(not sites or type_base >= end, "LSDA type entries")
    # A filter -1 has one exception-specification byte before alignment.
    position = type_base
    if any(-1 in site[4] for site in sites):
        require(position < limit and data[position] == 0, "LSDA exception specification")
        position += 1
    after = position
    while after < limit and data[after] == 0:
        after += 1
    require(after - position == 3, "LSDA padding")
    return after, sites


def generate():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == NODE_SHA256, "wrong node #115 input")
    elf = ELFFile(io.BytesIO(data))
    sections = {s.name: s for s in elf.iter_sections()}

    def read(address, size):
        offset, = elf.address_offsets(address, size)
        return data[offset:offset + size]

    cies, fdes = eh_frame_records(data)
    by_start = {f["start"]: f for f in fdes}
    starts = sorted(by_start)
    fde = by_start[VA]
    require(fde["end"] == END and fde["lsda"], "selected FDE extent/LSDA")
    cie = cies[fde["cie"]]

    def record(address):
        offset, = elf.address_offsets(address, 4)
        length = 4 + struct.unpack_from("<I", data, offset)[0]
        return offset, data[offset:offset + length].hex()

    fde_offset, fde_hex = record(fde["fde"])
    cie_offset, cie_hex = record(fde["cie"])
    except_table = sections[".gcc_except_table"]
    require(except_table["sh_addr"] == except_table["sh_offset"], "LSDA file mapping")
    lsda_end, sites = decode_lsda(data, fde["lsda"],
                                  except_table["sh_offset"] + except_table["sh_size"])
    require(sites == EXPECTED_SITES, "LSDA call sites")
    lsda_hex = data[fde["lsda"]:lsda_end].hex()
    require(lsda_hex == "ff9b190114301da001004d690000b60103c10101b9010e00007f000000000000",
            "LSDA bytes")

    target = read(VA, END - VA)
    require(sha(target) == TARGET_SHA256, "target body")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    relative = {r["r_offset"]: r["r_addend"]
                for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    require(not [p for p, destination in relative.items() if destination == VA],
            "unexpected RELATIVE slot for selected FDE")
    require(relative[0x64DF4A0] == 0x635DE30 and relative[0x64DF4C0] == 0x1680CAB,
            "allocator/panic GOT bindings")
    lines = []
    decoded = {}
    for insn in decoder.disasm(target, VA):
        decoded[insn.address - VA] = insn
        suffix = ""
        if insn.mnemonic in ("call", "jmp") and insn.operands[0].type == X86_OP_IMM:
            suffix = " ; dest=" + hex(insn.operands[0].imm)
        for operand in insn.operands:
            if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                slot = insn.address + insn.size + operand.mem.disp
                suffix += f" ; slot={slot:#x} relative={relative.get(slot, 0):#x}"
        lines.append(f"{insn.address:09x} +{insn.address - VA:04x} {insn.bytes.hex():24} "
                     f"{insn.mnemonic:8} {insn.op_str}{suffix}".rstrip())
    require(sum(i.size for i in decoded.values()) == END - VA, "incomplete target CFG decode")
    require(decoded[0x39].operands[0].imm == 0x2CCEEA0 and
            decoded[0x48].operands[0].imm == 0x2C99F50 and
            decoded[0xBC].operands[0].imm == 0x63F0A50, "direct CFG endpoints")
    require(decoded[0x26].mnemonic == "movabs" and
            decoded[0x26].operands[1].imm & 0xFFFFFFFFFFFFFFFF == 0x8000000000000008,
            "target niche immediate")
    require(decoded[0x43].mnemonic == "jae" and decoded[0x43].operands[0].imm == VA + 0x4F,
            "target niche branch")
    require(decoded[0xA0].mnemonic == "mov" and decoded[0xC1].mnemonic == "call",
            "LSDA landing pads")

    text = sections[".text"]
    text_data = text.data()

    def owner(pc):
        index = bisect.bisect_right(starts, pc) - 1
        if index < 0:
            return None
        candidate = by_start[starts[index]]
        return candidate if candidate["start"] <= pc < candidate["end"] else None

    def callers(destination):
        rows = []
        for match in re.finditer(b"\xe8", text_data):
            position = match.start()
            if position + 5 > len(text_data):
                continue
            pc = text["sh_addr"] + position
            displacement, = struct.unpack_from("<i", text_data, position + 1)
            if pc + 5 + displacement != destination:
                continue
            caller = owner(pc)
            if caller is None:
                continue
            code = {i.address: i for i in decoder.disasm(
                read(caller["start"], caller["end"] - caller["start"]), caller["start"])}
            require(pc in code and code[pc].mnemonic == "call" and code[pc].size == 5,
                    "direct-call candidate is not an instruction boundary")
            rows.append(dict(call=pc, caller=caller["start"], end=caller["end"]))
        return sorted(rows, key=lambda r: r["call"])

    def locations(caller):
        rows = []
        code = decoder.disasm(read(caller["start"], caller["end"] - caller["start"]), caller["start"])
        for insn in code:
            for operand in insn.operands:
                if operand.type != X86_OP_MEM or operand.mem.base != X86_REG_RIP:
                    continue
                slot = insn.address + insn.size + operand.mem.disp
                if slot not in relative:
                    continue
                try:
                    size, line, column = struct.unpack("<QII", read(slot + 8, 16))
                    if size > 4096:
                        continue
                    path = read(relative[slot], size).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    continue
                if "consensus" not in path:
                    continue
                row = dict(reference=insn.address, slot=slot, path=path, line=line, column=column)
                if row not in rows:
                    rows.append(row)
        return rows

    direct = callers(VA)
    require(len(direct) == 1 and direct[0] == dict(call=0x2CEEE7F, caller=0x2CEEC90, end=0x2CEEE92),
            "selected FDE direct callers")
    sole_caller = by_start[direct[0]["caller"]]
    require(not locations(sole_caller), "unexpected direct consensus Location")
    parents = callers(sole_caller["start"])
    require([r["call"] for r in parents] == [0x2AF2D6E, 0x2CBE3FE], "bounded parent callers")
    consensus = []
    for parent in parents:
        caller = by_start[parent["caller"]]
        found = locations(caller)
        require(found and {r["path"] for r in found} == {"node/src/consensus/server.rs"},
                "consensus caller Locations")
        require({r["line"] for r in found} == {46, 50, 83, 90, 207, 217},
                "consensus caller source lines")
        consensus.append(dict(**parent, path=[parent["caller"], sole_caller["start"], VA],
                              locations=found))
    report = dict(target_sha256=NODE_SHA256, start=VA, end=END, length=END - VA,
                  target_body_sha256=TARGET_SHA256, fde=fde, cie=cie,
                  fde_file_offset=fde_offset, cie_file_offset=cie_offset,
                  fde_hex=fde_hex, cie_hex=cie_hex, lsda_file_offset=fde["lsda"],
                  lsda_end=lsda_end, lsda_hex=lsda_hex, lsda_sites=sites,
                  direct_callers=direct, consensus_callers=consensus,
                  limitations=["FDE extent is not independent proof of source function boundaries.",
                               "Consensus caller Locations establish relevance, not payload ownership.",
                               "The original payload type and source-level drop implementation remain unknown."])
    disassembly = "\n".join(lines) + "\n"
    return {"target.bin": target, "target.json": (json.dumps(report, indent=2) + "\n").encode(),
            "target-disassembly.txt": disassembly.encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    outputs = generate()
    for name, body in outputs.items():
        if args.write:
            (HERE / name).write_bytes(body)
        else:
            require((HERE / name).read_bytes() == body, name + " drift")
    print("verified static target CFG, FDE/CFI/LSDA and two consensus caller paths")


if __name__ == "__main__":
    main()
