"""RE-010 #3919. Static comparison of the DEX scans inside both Rayon bridges. MIT."""
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
from census import (COLLECT, TWIN, HERE, ROOT, TARGET, ELFFile, digest, eh_frame_records,
                    frame, load_image, read_symbol, require)

LEFT, RIGHT = 0x5b389b0, 0x5b3aea0
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def build(directory):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "2", "--quiet", "--release",
                    "--offline", "--locked", "--manifest-path", HERE/"collect/Cargo.toml",
                    "--lib", "--target-dir", directory, "--", "-Csave-temps", "-Ccodegen-units=1"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    path, = (directory/"release/deps").glob("scan.scan.*rcgu.o")
    with path.open("rb") as f:
        elf = ELFFile(f)
        tab = elf.get_section_by_name(".symtab")
        sym, = [s for s in tab.iter_symbols() if "bridge_producer_consumer6helper" in s.name
                and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
        return read_symbol(elf, tab, sym)


def external(data, a):
    fields = {}
    insns = list(MD.disasm(data, a))
    starts = {i.address for i in insns}
    require(sum(i.size for i in insns) == len(data), "full decode")
    indirect = []
    for i in insns:
        rel = i.address-a
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts, "local CFG")
        if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
            require(i.imm_size == 4, "call field")
            fields[rel+i.imm_offset] = i.operands[0].imm
        if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_REG:
            indirect.append((rel, i.op_str))
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                require(i.disp_size == 4, "RIP field")
                fields[rel+i.disp_offset] = i.address+i.size+op.mem.disp
    require(len(indirect) == 3 and all(r == "r14" for _, r in indirect), "free calls")
    return fields, indirect, len(insns)


def twin(x, y):
    if len(x) != 2694 or len(y) != len(x):
        return False
    left, right = external(x, LEFT), external(y, RIGHT)
    fields = left[0]
    if left[1:] != right[1:] or fields.get(0x811) != 0x59ee530:
        return False
    if right[0] != {**fields, 0x811: 0x59ee920}:
        return False
    offsets = {j for i in fields for j in range(i, i+4)}
    return all(i in offsets or v == y[i] for i, v in enumerate(x))


def original(im, rows, addr, caller):
    row = rows[addr]
    n = row["end"]-addr
    p = im.offset(addr)
    q = im.offset(caller)+178
    require(n == 2694 and im.blob[q] == 0xe8 and
            caller+183+struct.unpack_from("<i", im.blob, q+1)[0] == addr, "bridge call")
    data = im.blob[p:p+n]
    fields, indirect, count = external(data, addr)
    require(fields[0x255] == fields[0x417] == 0x64e7178 and fields[0x86d] == 0x64df4a0,
            "amount and release slots")
    lsda = im.offset(row["lsda"])
    require(im.blob[lsda:lsda+5] == bytes.fromhex("ff9b690164"), "call site table")
    return dict(row=row, body=data.hex(), sha256=digest(data), instructions=count,
                external_fields=fields, indirect=indirect,
                cie=frame(im.blob, im.offset(row["cie"])).hex(),
                fde=frame(im.blob, im.offset(row["fde"])).hex(),
                lsda=im.blob[lsda:lsda+112].hex())


def loop(data, start, end, regs, exits):
    # Compare each local branch by its destination instruction index. Keep
    # external destinations explicit, including the two different panic edges.
    seq = list(MD.disasm(data[start:end], start))
    require(sum(i.size for i in seq) == end-start, "loop bounds")
    indices = {i.address: str(j) for j, i in enumerate(seq)}
    out = []
    for i in seq:
        if i.group(cs.CS_GRP_JUMP):
            dest = i.operands[0].imm
            args = indices[dest] if dest in indices else exits[dest]
        else:
            args = re.sub(r"\b\w+\b", lambda m: regs.get(m[0], m[0]), i.op_str)
        out.append(i.mnemonic+" "+args)
    return out


def main():
    im = load_image(expected=TARGET)
    rows = {r["start"]: r for r in eh_frame_records(im.blob)[1]}
    pair = [original(im, rows, a, c) for a, c in [(LEFT, COLLECT), (RIGHT, TWIN)]]
    x, y = [bytes.fromhex(t["body"]) for t in pair]
    require(twin(x, y) and pair[0]["lsda"] == pair[1]["lsda"], "join-only difference")
    fields = pair[0]["external_fields"]
    rel = im.relative()
    slots = {v: rel[v] for v in fields.values() if v in rel}
    require(slots[0x64e7178] == 0x447c3b0 and slots[0x64df4a0] == 0x635de30, "GOT")
    locations = []
    for va in (0x64768a8, 0x64aa638, 0x64bcbf0):
        n, line, col = struct.unpack_from("<QII", im.blob, im.offset(va)+8)
        q = im.offset(slots[va])
        locations.append((va, im.blob[q:q+n].decode(), line, col))
    for pos in (0xf1, 0x255, 0x417, 0x811, 0xa82):
        bad = bytearray(y)
        bad[pos] ^= 1
        require(not twin(x, bytes(bad)), "twin mutation")
    require(not twin(x, y[:-1]), "short twin")
    print("node115", TARGET)
    print("two 2694-byte FDEs", pair[0]["instructions"], "instructions each",
          len(fields), "external fields, only join differs, LSDA equal")
    print("five changed bytes and one short body rejected", locations)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        func = build(Path(tmp)/"a")
        require(func == build(Path(tmp)/"b"), "repeat")
    name, b, ops, cie, fde, lsda = func
    require(len(b) == 2874 and [(o, k, d) for o, k, d, s in ops if s == "amount"] ==
            [(0x267, 9, -4), (0x47d, 9, -4)], "source calls")
    print("two clean builds agree", len(b), "vs", len(x), "unmatched")
    target_regs = {"r13": "divisor", "rbx": "pdi", "rbp": "index"}
    canonical = loop(x, 0x270, 0x2f8, target_regs,
                     {0x229: "amount", 0x991: "add", 0x67c: "unwrap", 0x190: "skip"})
    for data, start, end, regs, amount, add, unwrap, skip in [
        (x, 0x430, 0x4b8, target_regs, 0x3ea, 0x9a0, 0x938, 0x350),
        (b, 0x280, 0x308, {"r12": "divisor", "r15": "pdi", "r13": "index"},
         0x23a, 0xa08, 0x6c3, 0x190),
        (b, 0x4a0, 0x52c, {"r12": "divisor", "r15": "pdi", "rbx": "index"},
         0x44a, 0xa50, 0x9a0, 0x3a0),
    ]:
        exits = {amount: "amount", add: "add", unwrap: "unwrap", skip: "skip"}
        require(loop(data, start, end, regs, exits) == canonical, "asset scan")
        bad = bytearray(data)
        bad[start+0x15] ^= 1
        require(loop(bytes(bad), start, end, regs, exits) != canonical, "isolation offset")
    print(len(canonical), "asset-loop instructions agree at both sites, three offset mutations rejected")
    record = dict(target_sha256=TARGET, originals=pair, slots=slots, locations=locations,
                  loop=canonical, source=dict(symbol=name, body=b.hex(), sha256=digest(b),
                  operands=ops, cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex()))
    path = HERE/"bridge.json"
    data = (json.dumps(record, indent=2, sort_keys=True)+"\n").encode()
    if sys.argv[1:] == ["--save"]:
        path.write_bytes(data)
    require(path.read_bytes() == data, "bridge evidence")


if __name__ == "__main__":
    main()
