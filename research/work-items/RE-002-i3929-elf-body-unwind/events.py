"""Close five missing poll_write event paths at the dispatcher ABI."""
from collections import defaultdict
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP

from check import probe, u


def successors(ins, table, t):
    edges = defaultdict(set)
    jumps = []
    rows = {}
    for a, i in ins.items():
        if i.mnemonic not in ("ret", "jmp", "ud2", "int3"):
            edges[a].add(a+i.size)
        if i.mnemonic.startswith("j"):
            if i.operands[0].type == X86_OP_IMM:
                edges[a].add(i.operands[0].imm)
            else:
                jumps.append(a)
        if i.mnemonic == "lea" and i.operands[1].mem.base == X86_REG_RIP:
            dest = a+i.size+i.disp
            if dest in range(table, table+64, 16):
                q = a+i.size
                load = ins[q]
                reg = i.reg_name(i.operands[0].reg)
                assert load.mnemonic == "movsxd" and load.op_str == f"rax, dword ptr [{reg} + rax*4]"
                add = ins[q+load.size]
                assert add.mnemonic == "add" and add.op_str == f"rax, {reg}"
                jump = add.address+add.size
                assert ins[jump].op_str == "rax"
                words = struct.unpack_from("<4i", t.data, t._offset(".rodata",dest))
                rows[dest] = [dest+w for w in words]
                assert all(x in ins for x in rows[dest])
                edges[jump].update(rows[dest])
    assert len(jumps) == len(rows) == 4 and all(edges[j] for j in jumps)
    return edges, rows[table+32]


def reaching(ins, edges, starts):
    # Restrict to normal flow from entry, excluding disconnected padding.
    seen, todo, pred = set(), [min(ins)], defaultdict(set)
    while todo:
        ip = todo.pop()
        if ip not in seen:
            seen.add(ip)
            for nxt in edges[ip]:
                if nxt in ins:
                    pred[nxt].add(ip)
                    todo.append(nxt)
    for start in starts:
        assert start in seen
        defs, visited, todo = set(), set(), [start]
        while todo:
            ip = todo.pop()
            if ip in visited:
                continue
            visited.add(ip)
            assert pred[ip]
            for prev in pred[ip]:
                i = ins[prev]
                writes = {i.reg_name(r) for r in i.regs_access()[1]}
                if i.mnemonic == "call":
                    todo.append(prev)
                    continue
                assert not writes.intersection({"rsp","esp","sp","spl"})
                if writes.intersection({"rbx","ebx","bx","bl","bh"}):
                    assert (i.mnemonic,i.op_str) == ("lea","rbx, [rsp + 0x340]")
                    defs.add(prev)
                else:
                    todo.append(prev)
        assert len(defs) == 11
        print("RBX",hex(start),len(visited),*(hex(ip) for ip in sorted(defs)))


SP = -0x100000
DYNAMIC = 0x64e0408


def event(ins, edges, arms, start, t, tag, bias=0):
    def ptr(addr):
        return int(t.slots[addr],16)

    def word(addr):
        if addr in t.slots:
            return ptr(addr)
        return struct.unpack_from("<Q", t.data, t._offset(".data.rel.ro",addr))[0]

    def address(i, operand):
        m = operand.mem
        assert not (m.index or m.segment)
        return (i.address+i.size if m.base == X86_REG_RIP else regs[m.base]) + m.disp

    got = start + ins[start].size + ins[start].disp
    assert (got == DYNAMIC) == (tag is not None)
    site = ptr(got)
    meta = ptr(site)
    assert ptr(meta+64) == site and word(meta+56) == 1
    field = ptr(meta+48)
    assert word(field+8) == 7 and t.data[ptr(field):ptr(field)+7] == b"message"
    regs = {X86_REG_RSP:SP}
    if start >= 0x2b05410:
        regs[cs.x86.X86_REG_RBX] = SP+0x340+bias
    mem, path = {}, []
    ip = start
    body = None
    for n in range(70):
        i = ins[ip]
        path.append(ip)
        nxt = ip+i.size
        if tag is not None and n == 12:
            # Checked switch shape. RAX holds the tag and then the jump target.
            assert i.mnemonic == "mov" and i.op_str.startswith("rax, qword ptr [")
            body = i.operands[1].mem.base
            assert not i.disp and not i.operands[1].mem.index
            for op in ("lea","movsxd","add","jmp"):
                i = ins[nxt]
                assert i.mnemonic == op
                path.append(nxt)
                nxt += i.size
            ip = arms[tag]
            continue
        op = i.mnemonic
        if op == "call":
            assert i.operands[0].type == X86_OP_IMM
            if i.operands[0].imm == 0x5d004c0:
                break
            assert i.operands[0].imm == 0x1799030 and tag == 2
            assert regs[cs.x86.X86_REG_RDI] == "body+24"
            regs = {r:v for r,v in regs.items() if i.reg_name(r) in ("rbx","r12","rsp")}
            regs[cs.x86.X86_REG_AL] = "H2"
        elif op == "jmp":
            nxt = i.operands[0].imm
        elif op == "test":
            assert n == 3 and regs[i.operands[0].reg] == 1
            assert i.operands[0].reg == i.operands[1].reg
        elif op == "je":
            assert n == 4
        elif op == "cmp":
            assert tag in (0,1) and i.operands[0].mem.base == body
            assert i.disp == 8 and i.operands[1].imm == 0
        elif op == "sete":
            assert tag in (0,1) and i.op_str == "al"
            regs[cs.x86.X86_REG_AL] = "zero"
        elif op == "xor":
            assert tag == 3 and i.op_str == "eax, eax"
            regs[cs.x86.X86_REG_AL] = "false"
        else:
            assert op in ("lea","mov","movdqu","movups")
            dst,src = i.operands
            if src.type == X86_OP_IMM:
                val = src.imm
            elif src.type == X86_OP_REG:
                val = regs[src.reg]
            else:
                if tag == 2 and op == "lea" and src.mem.base == body:
                    assert dst.reg == cs.x86.X86_REG_RDI and i.disp == 24 and not src.mem.index
                    val = "body+24"
                elif op == "lea":
                    val = address(i,src)
                else:
                    addr = address(i,src)
                    val = (word(addr),word(addr+8)) if src.size == 16 else word(addr)
            if dst.type == X86_OP_REG:
                regs[dst.reg] = val
            else:
                assert dst.mem.base == X86_REG_RSP
                addr = address(i,dst)
                assert addr % 8 == 0 and dst.size in (1,8,16)
                for k,v in enumerate(val if dst.size == 16 else (val,)):
                    mem[addr+8*k] = v
        ip = nxt
    else:
        raise AssertionError("dispatcher missing")
    assert all(y in edges[x] for x,y in zip(path,path[1:]))
    e = regs[cs.x86.X86_REG_RDI]
    assert mem[e] == 1 and mem[e+24] == meta
    vs = mem[e+16]
    assert mem[vs+8] == 1 and mem[vs+16] == meta+48
    entry = mem[vs]
    key,msg,vt = (mem[entry+k] for k in (0,8,16))
    assert [mem[key+8*k] for k in range(5)] == [field,1,site,ptr(meta+72),0]
    assert [word(vt+8*k) for k in range(4)] == [0,16,8,0x5d00090]
    lit,arg = mem[msg],mem[msg+8]
    if tag is not None:
        assert lit == 0x4457a2 and mem[arg+8] == ptr(0x64e0418) == 0x16896b0
        assert mem[mem[arg]] == ("zero","zero","H2","false")[tag]
    else:
        assert lit == 0x60643e and arg == 45
    print("event",tag,*(hex(v) for v in (got,site,meta,vt,lit,e-SP,vs-SP,entry-SP,key-SP,msg-SP,ip)))
    print("path",",".join(f"{x-start:x}" for x in path), b"".join(ins[x].bytes for x in path).hex())
    return site


def main():
    t = u.load_target()
    print("node #115",u.SHA256)
    obj, _, _, _ = probe(sys.argv[1])
    # Verify compiler PC32 operands, lengths and the bool formatter GOT reference.
    checked = []
    for names,s,_,length in obj.functions():
        if not any("poll_catch" in n for n in names) or length not in (8248,8264):
            continue
        checked.append(length)
        hits = []
        for pos,(kind,sym,add) in obj.relocations(s).items():
            if kind == 9 and "fmtbNtB5_7Display3fmt" in obj.symbol(sym):
                print("bool",length,hex(pos),obj.symbol(sym))
                hits.append("bool")
            if kind != 2:
                continue
            sec,off = obj.place((kind,sym,add))
            for va,n in ((0x4457a2,57),(0x60643e,22)):
                blob = obj.section(sec)[off+4:off+4+n]
                if blob == t.data[va:va+n]:
                    print("literal",length,hex(pos),hex(va),blob.hex())
                    hits.append(va)
        assert hits.count("bool") == hits.count(0x4457a2) == 1 and hits.count(0x60643e) == 2
    assert sorted(checked) == [8248,8264]
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    previous = (Path(__file__).parent.parent/"RE-002-i3929-elf-tracing-events/offline.log").read_text()
    resolved = set()
    assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    for f,tab,start in [(0x14ddb10,0x464da4,0x14de014),(0x16d05d0,0x47ccb8,0x16d0ce5),
                        (0x2b05410,0x60440c,0x2b077c6)]:
        ins = {i.address:i for i in md.disasm(t.body(f,t.fdes[f]["end"]-f),f)}
        edges,arms = successors(ins,tab,t)
        extra = [0x2b07b9a,0x2b07d79] if f == 0x2b05410 else []
        if extra:
            reaching(ins,edges,[start]+extra)
        for ip in [start]+extra:
            for tag in range(4) if ip == start else (None,):
                site = event(ins,edges,arms,ip,t,tag)
                assert f"open {f:#x} {site:#x} " in previous
                resolved.add((f,site))
                if extra:
                    try:
                        event(ins,edges,arms,ip,t,tag,8)
                    except (KeyError,AssertionError):
                        continue
                    raise AssertionError("accepted shifted RBX")
    assert len(resolved) == 5
    print("five previously open pairs, fourteen paths, six shifted RBX controls")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    main()
