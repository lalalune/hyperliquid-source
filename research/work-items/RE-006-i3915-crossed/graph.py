"""RE-006 #3915. Record complete FDE bounds and typed inter-function references."""
import json
import sys

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_REG_R13
from verify import HERE, Node, SHA, check, sha
from fde_extents import uleb

PAIRS = (
    (0x58e74c0, 0x58e8970, 5288),
    (0x23d4790, 0x23d76c0, 12076),
    (0x5b5bde0, 0x5b5bc90, 325),
    (0x29f9b70, 0x29fa7c0, 447),
    (0x5943850, 0x5943160, 1772),
    (0x24261d0, 0x24269b0, 2012),
)
EDGES = {
    0x58e74c0: [0x50eb430, 0x5b5bde0, 0x518f240, 0x518f240, 0x50eae70],
    0x58e8970: [0x50eb690, 0x5b5bc90, 0x518f240, 0x518f240, 0x50eadd0],
    0x23d4790: [0x22f6af0, 0x29f9b70, 0x22f5f50],
    0x23d76c0: [0x22f6600, 0x29fa7c0, 0x22f5ff0],
    0x5b5bde0: [0x5943850],
    0x5b5bc90: [0x5943160],
    0x29f9b70: [0x24261d0],
    0x29fa7c0: [0x24269b0],
    0x5943160: [0x4ef4010, 0x57f7bd0, 0x57fbf50]*3,
    0x24261d0: [0x26f5c10, 0x24c6ea0, 0x24c68e0]*2+[0x24c68e0,0x26f5c10,0x24c6ea0],
}
EDGES[0x5943850] = EDGES[0x5943160]
EDGES[0x24269b0] = EDGES[0x24261d0]


def cleanup(node, addr, size):
    if not addr:
        return []
    header = node.read(addr,4,".gcc_except_table")
    check(header[:3]==bytes([255,255,1]) and header[3]<128,"cleanup LSDA")
    table = node.read(addr+4,header[3],".gcc_except_table")
    pos, rows = 0, []
    while pos < len(table):
        start, pos = uleb(table,pos,len(table))
        length, pos = uleb(table,pos,len(table))
        pad, pos = uleb(table,pos,len(table))
        action, pos = uleb(table,pos,len(table))
        check(start+length<=size and pad<size and action==0,"cleanup entry")
        rows.append([start,length,pad])
    return rows


def analyze(node, dis, start, size):
    frame = node.fdes[start]
    check(frame["end"] == start+size, "end")
    body = node.read(start,size)
    ins = {i.address: i for i in dis.disasm(body,start)}
    check(sum(i.size for i in ins.values())==size, "linear disassembly")
    direct, jumps, refs = [], [], []
    last_r13 = None
    for a,i in ins.items():
        end = a+i.size
        if i.group(cs.CS_GRP_JUMP):
            target, = i.operands
            check(target.type==X86_OP_IMM and target.imm in ins, "branch "+hex(a))
            jumps.append((a-start,target.imm-start))
        elif i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
            dest = i.operands[0].imm
            check(dest in node.fdes or dest==0x63f0a50, "direct target "+hex(dest))
            direct.append(dest)
            refs.append((a-start,"call",hex(dest)))
        elif i.mnemonic == "call" and i.operands[0].type == X86_OP_REG:
            check(i.operands[0].reg == X86_REG_R13 and last_r13==0x64dfb50, "register call")
            refs.append((a-start,"call r13 via",hex(last_r13)))
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                dest = end + op.mem.disp
                refs.append((a-start,i.mnemonic+" via RIP",hex(dest)))
                if i.mnemonic == "mov" and i.operands[0].reg == X86_REG_R13:
                    last_r13 = dest
    required = EDGES[start]
    check([a for a in direct if a in required]==required, "call order "+hex(start))
    cleanups = cleanup(node,frame["lsda"],size)
    pending = [start]+[start+row[2] for row in cleanups if row[2]]
    reached = set()
    while pending:
        a = pending.pop()
        if a in reached:
            continue
        reached.add(a)
        i = ins[a]
        if i.group(cs.CS_GRP_JUMP):
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("ret","ud2","jmp") and a+i.size in ins:
            pending.append(a+i.size)
    other = [hex(a-start) for a,i in ins.items() if a not in reached and i.mnemonic!="nop"]
    check(not other,"unaccounted code "+str(other))
    print(f"{start:#x}..{start+size:#x} {len(ins)} instructions, {len(jumps)} local jumps,"
          f" {len(direct)} direct calls, {len(other)} non-NOPs outside entry plus cleanup walk")
    return dict(start=hex(start), end=hex(start+size), cie=hex(frame["cie"]), fde=hex(frame["fde"]),
                lsda=hex(frame["lsda"]) if frame["lsda"] else None, sha256=sha(body),
                cleanup_rows=cleanups, instructions=len(ins), reached=len(reached), outside=other, branches=len(jumps),
                jump_pairs_sha256=sha(json.dumps(jumps, sort_keys=True).encode()), refs=refs)


def main():
    node = Node()
    dis = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    dis.detail = True
    result = []
    for a,b,n in PAIRS:
        x, y = [analyze(node,dis,k,n) for k in (a,b)]
        check(x["jump_pairs_sha256"]==y["jump_pairs_sha256"], "local jumps")
        check([(off,kind) for off,kind,_ in x["refs"]]==[(off,kind) for off,kind,_ in y["refs"]], "ref offsets")
        check(x["cleanup_rows"]==y["cleanup_rows"],"LSDA pair")
        result.extend([x,y])
    print("Same local branch pairs and reference sites within each pair")
    path = HERE/"edges.json"
    data = json.dumps(dict(node=SHA,functions=result),indent=1, sort_keys=True)+"\n"
    if sys.argv[1:]==["--write"]:
        path.write_text(data)
    check(path.read_text()==data,"graph drift")
    print(path.name,sha(data.encode()))


if __name__=="__main__":
    main()
