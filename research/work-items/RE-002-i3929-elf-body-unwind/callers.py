"""Check the two stack-indexed switches and replacement of the old Body."""
import struct

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_REG_RIP, X86_REG_RSP


def check(body, start, table, arms, drop, refs=None):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(body, start))
    assert ins[-1].address+ins[-1].size == start+len(body)
    index = {i.address:n for n,i in enumerate(ins)}
    a = [index[ip] for ip in arms]

    def base(i):
        if i.mnemonic == "lea" and i.operands[1].mem.base == X86_REG_RIP:
            if refs is None:
                return i.address+i.size+i.disp
            return refs.get(i.address+i.disp_offset)

    def stack(i, op):
        x = i.operands[op]
        assert x.type == X86_OP_MEM and x.mem.base == X86_REG_RSP and not x.mem.index
        return x.mem.disp

    def emit(label, group):
        print(label, hex(group[0].address), b"".join(i.bytes for i in group).hex())

    def branch(i, op):
        assert i.mnemonic == op
        return index[i.operands[0].imm]

    def vector(group, load, reg):
        places = {}
        for i in group:
            assert i.mnemonic in ("movups", "movaps", "movdqa", "movdqu")
            x, y = i.operands if load else reversed(i.operands)
            assert y.type == X86_OP_MEM and y.size == 16 and not y.mem.index and y.mem.base == reg
            places[i.reg_name(x.reg)] = y.mem.disp
        loc = places["xmm0"]
        assert places == {f"xmm{k}":loc+16*k for k in range(3)}
        return loc

    print("caller", hex(start), len(body), "table", hex(table), "arms", *(hex(ip) for ip in arms))
    k, = [n for n,i in enumerate(ins) if base(i) == table]
    j, = [n for n,i in enumerate(ins) if base(i) == table+16]
    for n in k,j:
        assert ins[n-1].mnemonic == "mov" and ins[n-1].op_str.startswith("rax, ")
        assert [(i.mnemonic,i.op_str) for i in ins[n:n+4]][1:] == [
            ("movsxd","rax, dword ptr [rcx + rax*4]"), ("add","rax, rcx"), ("jmp","rax")]
        assert ins[n].op_str.startswith("rcx, ")
    # memcpy transfers the header. The three following vector loads start at
    # exactly source + size, independently of frame size and LEA displacement.
    seq = ins[k-14:k-3]
    size, dest, src, call, addr = seq[:5]
    assert size.mnemonic == "mov" and size.op_str == "edx, 0xd8"
    assert dest.mnemonic == src.mnemonic == addr.mnemonic == "lea"
    assert [i.op_str.split(",")[0] for i in (dest,src,addr)] == ["rdi","rsi","rax"]
    assert call.mnemonic == "call" and call.operands[0].mem.base == X86_REG_RIP
    assert (call.address+call.size+call.disp == 0x64df508 if refs is None
            else refs[call.address+call.disp_offset] == "memcpy")
    first = stack(addr,1)+vector(seq[5:8], True, addr.operands[0].reg)
    assert first == stack(src,1)+216
    slot = vector(seq[8:11], False, X86_REG_RSP)
    assert slot == stack(ins[k-1],1) == stack(ins[j-1],1)
    emit("producer", ins[k-14:k+4])
    assert ins[k-3].mnemonic == "mov" and stack(ins[k-3],0) == stack(dest,1)-8
    assert ins[k-2].mnemonic == "mov" and ins[k-2].operands[1].imm == 1
    flag = ins[k-2].op_str.split(",")[0]

    for tag, field in [(0,8),(1,8),(2,24),(4,8),(5,8),(6,16)]:
        i = ins[a[tag]]
        assert i.mnemonic == ("lea" if tag == 2 else "mov")
        assert stack(i,1) == slot+field
        emit("arm"+str(tag), ins[a[tag]:a[tag]+(4 if tag in (0,1,4) else 2)])
    assert ins[a[0]+1].mnemonic == "mov" and stack(ins[a[0]+1],0) == slot+8
    assert ins[a[0]+1].operands[1].imm == 0
    assert ins[a[4]+3].mnemonic == "mov" and stack(ins[a[4]+3],1) == slot+24
    assert a[2]+5 == j and ins[a[2]].op_str.startswith("rdi, ")
    assert ins[j-4].mnemonic == "call" and ins[j-3].op_str == "al, al"
    assert branch(ins[j-2],"jne") == branch(ins[a[1]+2],"je") == branch(ins[a[0]+3],"je")
    emit("second switch", ins[j-5:j+4])

    # Both encoded lengths feed the same unsigned comparison. The length
    # either stays in RBP or is spilled before the compare.
    shared = branch(ins[a[5]+1],"jmp")
    assert shared == branch(ins[a[6]+1],"jmp") == a[1]+3
    cmp = shared + int(ins[shared].mnemonic == "mov")
    reg = ins[cmp].op_str.split(",")[0]
    assert all(ins[a[tag]].op_str.startswith(reg+", ") for tag in (1,5,6))
    assert ins[cmp].mnemonic == "cmp" and ins[cmp].operands[1].imm == -3
    assert ins[cmp+2].mnemonic == "xor" and ins[cmp+2].op_str == f"{flag}, {flag}"
    n = cmp+3
    assert branch(ins[cmp+1],"ja") == branch(ins[a[3]],"jmp") == n and a[3] == a[7]
    assert vector(ins[n:n+3],True,X86_REG_RSP) == slot
    scratch = vector(ins[n+3:n+6],False,X86_REG_RSP)
    saved = vector(ins[n+6:n+9],False,X86_REG_RSP)
    assert abs(saved-scratch) >= 48
    ptr, test, skip, arg, cleanup = ins[n+9:n+14]
    old = ptr.operands[0].reg
    assert ptr.mnemonic == "mov" and ptr.disp == 0x1e8 and not ptr.operands[1].mem.index
    assert test.mnemonic == "cmp" and test.operands[0].mem.base == old and test.disp == 0
    assert test.operands[1].imm == 4 and branch(skip,"je") == n+14
    assert arg.mnemonic == "mov" and arg.op_str == "rdi, "+ptr.reg_name(old)
    assert cleanup.mnemonic == "call"
    assert (cleanup.operands[0].imm == drop if refs is None
            else refs[cleanup.address+cleanup.imm_offset] == drop)
    r = n+14
    if ins[r].mnemonic == "mov":
        assert ins[r].op_str == "rbp, r15"
        r += 1
    assert vector(ins[r:r+3],True,X86_REG_RSP) == saved
    assert vector(ins[r+3:r+6],False,old) == 0
    emit("replacement", ins[shared:r+6])
    print("source body scratch saved drop-call target", *(hex(v) for v in
          (first,slot,scratch,saved,cleanup.address,drop)))


def compare(t, obj, drop, candidates):
    for f, table, d in [(0x14ddb10,0x464da4,0x14d5090), (0x16d05d0,0x47ccb8,0x16ce360),
                        (0x2b05410,0x60440c,0x2ab0bd0)]:
        assert d in candidates
        words = struct.unpack_from("<8i", t.data, t._offset(".rodata", table))
        arms = [table+16*(i//4)+w for i,w in enumerate(words)]
        check(t.body(f,t.fdes[f]["end"]-f),f,table,arms,d)
    counts = []
    for names,sec,off,size in obj.functions():
        if not any("poll_catch" in n for n in names):
            continue
        refs = {}
        for pos,(kind,sym,add) in obj.relocations(sec).items():
            ix = obj.syms[sym][2]
            if kind == 2 and "poll_catch" in obj.section_name(ix):
                tab = ix
                refs[pos] = add+4
            elif kind == 4 and ix == drop:
                assert add == -4
                refs[pos] = drop
            elif kind == 9 and obj.symbol(sym) == "memcpy":
                refs[pos] = "memcpy"
        rows = obj.relocations(tab)
        counts.append(len(rows))
        if len(rows) != 16:
            continue
        assert off == 0 and len(obj.section(sec)) == size
        arms = []
        for p in range(0,32,4):
            ix,value = obj.place(rows[p])
            assert ix == sec
            arms.append(value-p%16)
        print(names[0])
        check(obj.section(sec),0,0,arms,drop,refs)
    assert sorted(counts) == [8,16,16]
