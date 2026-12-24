"""Static #115 average batch caller proof. Run from repository root."""
import csv
import hashlib
import json
import platform
import re
import struct
from collections import deque
from pathlib import Path

import capstone as cs
import elftools
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BATCH = 0x447f950
PEER = 0x38b7320
# FDE, call, row pointer offset, timestamp slot, vector slot, first vector store
CASES = [
    (0x2bf2ed0, 0x2bf42d6, 0x7c8, 0x250, 0xd0, 0x2bf419e),
    (0x54cfa90, 0x54d0f22, 0x1338, 0xb0, 0x570, 0x54d0ded),
    (0x54d57b0, 0x54d6bf9, 0x7c8, 0xa0, 0x570, 0x54d6aca),
]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def frame(elf, row):
    # This CIE uses pcrel sdata4 for the initial location and LSDA.
    eh = elf.get_section_by_name(".eh_frame")
    va, cie = (int(row[k], 16) for k in ("fde_va", "cie_va"))
    data = eh.data()
    co = cie - eh["sh_addr"]
    require(data[co+8:co+14] == b"\x01zPLR\0" and data[co+23:co+25] == b"\x1b\x1b", "CIE encodings")
    require(va >= eh["sh_addr"], "FDE location")
    off = va - eh["sh_addr"]
    length, back, rel, size, aug, lsda = struct.unpack_from("<IIiIBi", data, off)
    require(17 <= length <= len(data)-off-4, "FDE length")
    require(va + 4 - back == cie == 0x103d604 and aug == 4, "CIE")
    require(va + 17 + lsda == int(row["lsda_va"], 16), "LSDA")
    start = va + 8 + rel
    require(start == int(row["start_va"], 16) and
            start + size == int(row["end_va"], 16), "FDE extent")
    print(f"FDE {va:#x} {start:#x}..{start+size:#x} header={data[off:off+21].hex()}")
    return size


def reg(i, n):
    name = i.reg_name(n) or ""
    if name.startswith("e"):
        return "r" + name[1:]
    for stem in "abcd":
        if name in (stem + "l", stem + "h"):
            return "r" + stem + "x"
    if name in ("sil", "dil", "bpl", "spl"):
        return "r" + name[:-1]
    return re.sub(r"^(r[0-9]+)[dwb]$", r"\1", name)


def stack(d):
    return ("rsp", d)


def transfer(i, before, ptr):
    """Track only facts common to incoming explicit normal edges."""
    out = before.copy()
    ops = i.operands
    if i.mnemonic == "cmp" and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
        mem = ops[1].mem
        if (before.get(reg(i, ops[0].reg)) == (8, "k") and ops[0].size == 8
                and before.get(reg(i, mem.base)) == (8, "S")
                and not mem.index and mem.disp == ptr + 8):
            out["rflags"] = i.address
            return out
    if i.mnemonic == "call":
        out.pop("rflags", None)
        if ops[0].type == X86_OP_IMM and ops[0].imm == PEER:
            out["peer"] = i.address
        for key in "rax rcx rdx rdi rsi r8 r9 r10 r11".split():
            out.pop(key, None)
        return out
    for n in i.regs_access()[1]:
        out.pop(reg(i, n), None)
    for op in ops:
        if op.type == X86_OP_MEM and op.access & cs.CS_AC_WRITE and reg(i, op.mem.base) == "rsp":
            for key in list(out):
                if isinstance(key, tuple) and key[1] < op.mem.disp + op.size and key[1] + out[key][0] > op.mem.disp:
                    del out[key]
    if i.mnemonic not in ("mov", "lea", "imul", "add") or len(ops) < 2:
        return out
    dst, src = ops[:2]
    val = None
    if src.type == X86_OP_REG:
        val = before.get(reg(i, src.reg))
    elif src.type == X86_OP_MEM and not src.mem.index:
        base, d = reg(i, src.mem.base), src.mem.disp
        if base == "rsp":
            val = (8, stack(d)) if i.mnemonic == "lea" else before.get(stack(d))
        elif before.get(base) == (8, "S") and i.mnemonic == "mov":
            val = (src.size, ("load", d))
        elif before.get(base) == (8, "row") and i.mnemonic == "lea":
            val = (8, ("row+", d))
    if i.mnemonic == "imul":
        val = (8, "stride") if len(ops) == 3 and ops[2].imm == 0x510 and val == (8, "k") else None
    if i.mnemonic == "add":
        val = (8, "row") if dst.type == X86_OP_REG and before.get(reg(i, dst.reg)) == (8, ("load", ptr)) and val == (8, "stride") else None
    if val and val[0] == dst.size == src.size:
        if dst.type == X86_OP_REG:
            out[reg(i, dst.reg)] = val
        elif dst.type == X86_OP_MEM and reg(i, dst.mem.base) == "rsp" and not dst.mem.index:
            out[stack(dst.mem.disp)] = val
    return out


def flow(ins, start, site, ptr):
    states = {start: {"rsi": (8, "S"), "rdx": (8, "k")}}
    pending = deque([start])
    indirect = set()
    exits = set()
    while pending:
        pc = pending.popleft()
        if pc == site:
            continue
        i = ins[pc]
        if i.mnemonic in ("ret", "ud2", "int3"):
            continue
        targets = [] if i.mnemonic == "jmp" else [pc + i.size]
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type == X86_OP_IMM:
                targets.append(i.operands[0].imm)
            else:
                indirect.add(pc)
        after = transfer(i, states[pc], ptr)
        for dest in targets:
            if dest not in ins:
                require(dest < start or dest >= max(ins) + ins[max(ins)].size, "instruction boundary")
                restore = [x for a, x in ins.items() if pc-17 <= a < pc]
                require(i.mnemonic == "jmp" and len(restore) == 7
                        and restore[0].mnemonic == "add" and restore[0].op_str.startswith("rsp, ")
                        and [x.op_str for x in restore[1:] if x.mnemonic == "pop"]
                        == ["rbx", "r12", "r13", "r14", "r15", "rbp"], "tail exit")
                exits.add((pc, i.mnemonic, dest))
                continue
            edge = after
            if i.mnemonic == "jae" and dest == pc + i.size and "rflags" in after:
                edge = dict(after, guard=(after["rflags"], pc))
            old = states.get(dest)
            new = edge if old is None else {k: v for k, v in old.items() if edge.get(k) == v}
            if old != new:
                states[dest] = new
                pending.append(dest)
    require(site in states, "unreachable")
    print("external edges", len(exits), " ".join(f"{pc:x}:{op}->{d:x}" for pc, op, d in sorted(exits)))
    return states, indirect


def trace(body, case):
    start, site, ptr, time, vec, first = case
    ins = {i.address: i for i in MD.disasm(body, start)}
    states, indirect = flow(ins, start, site, ptr)
    final = states[site]
    require(ins[site].mnemonic == "call" and ins[site].size == 6, "call boundary")
    require(not indirect, "unresolved jump")
    require(final.get("rdi") == (8, "row"), "owner")
    require(final.get("rsi") == (8, stack(time)), "time pointer")
    require(final.get("rdx") == (8, stack(vec)), "vector pointer")
    for d in (0, 4, 8):
        require(final.get(stack(time+d)) == (4, ("load", 0x60+d)), "time source")
    cmp_pc, branch = final["guard"]
    peer = final["peer"]
    require(first < cmp_pc < branch < peer < site, "late unsigned guard")
    require(ins[branch].operands[0].imm > site, "guard destination")
    prior = states[peer]
    require(prior.get("rdi") == (8, ("row+", 0x1f8)) and
            prior.get("rcx") == (8, ("row+", 0x4c8)) and
            prior.get("r8") == (8, "row"), "peer fields")
    block = [i for pc, i in ins.items() if first <= pc <= site]
    require([i.address for i in block if i.group(cs.CS_GRP_JUMP)] == [branch], "branch")
    require([i.address for i in block if i.mnemonic == "call"][-2:] == [peer, site], "calls")
    require(not any(i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM
                    and first < i.operands[0].imm <= site for i in ins.values()), "side entry")
    stores = []
    for i in block:
        for op in i.operands:
            if (op.type == X86_OP_MEM and op.access & cs.CS_AC_WRITE
                    and reg(i, op.mem.base) == "rsp" and op.mem.disp < vec+24
                    and op.mem.disp + op.size > vec):
                require(i.mnemonic == "mov" and op.size == 8 and not op.mem.index, "vec write")
                stores.append((op.mem.disp, i.operands[1].reg, i.address))
    require([d for d, _, _ in stores] == [vec, vec+8, vec+16], "vector layout")
    count = stores[0][1]
    require(count and count == stores[2][1] and all(
        count not in i.regs_access()[1] for i in block if i.address < stores[2][2]), "cap=len")
    print(f"site={site:#x} reached={len(states)} guard={cmp_pc:#x}/{branch:#x} "
          f"row=*(S+{ptr:#x})+0x510*k time=rsp+{time:#x} from=S+0x60..0x6c "
          f"vec=rsp+{vec:#x} cap=len={MD.reg_name(count)} peer={peer:#x}")
    print(f"{first:#x} vector through call {body[first-start:site+6-start].hex()}")


def binding(raw, slot):
    offset, info, target = struct.unpack("<QQq", raw)
    require((offset, info, target) == (slot, 8, BATCH), "RELATIVE binding")


def compare(target):
    old = Path(__file__).resolve().parent.parent / "RE-007-node115-risk-average-samples"
    built = (old / "bodies.bin").read_bytes()
    record = json.loads((old / "records.json").read_text())["records"][0]
    require(hashlib.sha256(built).hexdigest() == record["source_body_sha256"], "object digest")
    require(len(built) == len(target) == 360, "extent")
    diffs = {i for i, (a, b) in enumerate(zip(built, target)) if a != b}
    fields = set()
    for r in record["relocations"]:
        p = r["offset"]
        dest = BATCH + p + 4 + struct.unpack_from("<i", target, p)[0]
        require(r["width"] == 4 and r["addend"] == -4 and dest == int(r["resolved"], 16), "reloc")
        fields.update(range(p, p+4))
        print(f"+{p:#x} type={r['kind']} {built[p:p+4].hex()} -> {target[p:p+4].hex()} = {dest:#x}")
    require(len(diffs) == 23 and len(fields) == 24 and diffs <= fields, "raw delta")
    print("registered batch differences", " ".join(map(hex, sorted(diffs))))


def main():
    require(hashlib.sha256(NODE.read_bytes()).hexdigest() == SHA, "node digest")
    print(SHA, "Python", platform.python_version(), "Capstone", cs.__version__, "pyelftools", elftools.__version__)
    with NODE.open("rb") as f, open("work/index/node-115-fde.tsv") as index:
        elf = ELFFile(f)
        sec = elf.get_section_by_name(".text")
        data, base = sec.data(), sec["sh_addr"]
        rows = {int(r["start_va"], 16): r for r in csv.DictReader(index, delimiter="\t")}
        size = frame(elf, rows[BATCH])
        compare(data[BATCH-base:BATCH-base+size])
        frame(elf, rows[PEER])
        rela = elf.get_section_by_name(".rela.dyn").data()
        hits = [rela[n:n+24] for n in range(0, len(rela), 24)
                if struct.unpack_from("<q", rela, n+16)[0] == BATCH]
        raw, = hits
        slot = struct.unpack_from("<Q", raw)[0]
        got = elf.get_section_by_name(".got")
        require(got["sh_addr"] <= slot <= got["sh_addr"] + got["sh_size"] - 8, "GOT")
        binding(raw, slot)
        print(f".rela.dyn {raw.hex()} slot={slot:#x}")
        for byte in (0, 8, 16):
            corrupt = bytearray(raw)
            corrupt[byte] ^= 1
            try:
                binding(corrupt, slot)
            except ValueError as exc:
                print(f"corrupt RELA byte {byte} rejected: {exc}")
            else:
                raise ValueError("accepted corrupt relocation")
        sites = [base+m.start() for m in re.finditer(b"\xff\x15", data)
                 if m.start()+6 <= len(data) and
                 base+m.start()+6+struct.unpack_from("<i", data, m.start()+2)[0] == slot]
        require(sites == [case[1] for case in CASES], "FF15 xrefs")
        for case in CASES:
            start = case[0]
            size = frame(elf, rows[start])
            trace(data[start-base:start-base+size], case)
    print("PASS 3 indexed average batch callers")


if __name__ == "__main__":
    main()
