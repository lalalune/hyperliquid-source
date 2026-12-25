"""RE-010 #3914. Interpret the final nonce resize stores up to guard disposal."""
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"relocate"))
from loop import cold, edges, r, reserve
from guard import cleanup
from capstone.x86 import X86_OP_REG, X86_OP_MEM

# Entry, transfer entry, transfer fallthrough, underflow, drop, return join.
PROBE = (0x2f5e3, 0x2f5f5, 0x2f73a, 0x2f8c3, 0x2f774, 0x2f54e)
NODE = (0x3ee1364, 0x3ee1371, 0x3ee14a9, 0x3ee14b7, 0x3ee151d, 0x3ee12be)
MAX = (1 << 64)-1


def trace(code, bounds, capacity, count, seen):
    pc, scan, done, panic, drop, join = bounds
    probe = bounds == PROBE
    old = ("old_ctrl", "old_mask", "old_growth", count)
    mem = {("rbx", 8*k): v for k,v in enumerate(old)}
    mem["rsp", 80 if probe else 8] = capacity
    regs = {"r12": ("ctrl",), "rcx" if probe else "rbp": ("mask",)}
    zero = borrow = None
    visited = set()
    writes = set()
    scanned = False
    while pc != drop:
        if pc == scan:
            scanned = True
            assert count
            # Transfer terminates with zero remaining and preserves these roles.
            regs = {k:regs[k] for k in ("r12", "rcx" if probe else "rbp")}
            pc = done
        if pc == panic:
            assert count > capacity and not any(k[0]=="rbx" for k in writes)
            return "overflow"
        assert pc not in visited
        visited.add(pc)
        seen.add(pc)
        i = code[pc]
        pc += i.size
        ops = i.operands

        def addr(op):
            assert op.type == X86_OP_MEM and not op.mem.index and not op.mem.segment
            return i.reg_name(op.mem.base), op.mem.disp

        def read(op):
            if op.type == X86_OP_REG:
                return regs[i.reg_name(op.reg)]
            base, off = addr(op)
            return tuple(mem[base,j] for j in range(off,off+op.size,8))

        def write(op, values):
            if op.type == X86_OP_REG:
                regs[i.reg_name(op.reg)] = values
            else:
                base, off = addr(op)
                for j,val in zip(range(off,off+op.size,8),values,strict=True):
                    writes.add((base,j))
                    mem[base,j] = val

        m = i.mnemonic
        if m in ("mov","movups","movdqu"):
            assert ops[0].size == ops[1].size in (8,16)
            write(ops[0],read(ops[1]))
        elif m in ("test","cmp","sub"):
            assert ops[0].size == ops[1].size == 8
            (x,), (y,) = map(read,ops)
            if m == "test":
                assert x == y == count
                zero = x == 0
            else:
                assert (x,y) == (capacity,count)
                borrow = x < y
                if m == "sub":
                    write(ops[0],((x-y)&MAX,))
        elif m == "xor":
            assert i.op_str == "eax, eax"
            regs["rax"] = (0,)
        elif m == "lea":
            assert i.op_str == "rdi, [rsp + 0x18]" and pc == drop
        else:
            if m == "je":
                assert zero is not None
                take = zero
            else:
                assert borrow is not None and m in ("jb","jae")
                take = borrow if m == "jb" else not borrow
            if take:
                pc = ops[0].imm
    assert count <= capacity and code[drop-5].mnemonic == "lea"
    assert scanned == bool(count)
    assert (done in visited) == (probe or count != 0)
    assert writes == ({("rbx",j) for j in range(0,32,8)} |
                      {("rsp",j) for j in range(48,80,8)} |
                      ({("rsp",16)} if probe else set()))
    table = tuple(mem["rbx",j] for j in range(0,32,8))
    guard = tuple(mem["rsp",j] for j in range(48,80,8))
    assert guard == old and table == ("ctrl","mask",capacity-count,count)
    return table, guard


def inspect(e,t,f):
    s,a,v,b = reserve(e,t,f)
    assert s == 0x2f160
    md = edges.cs.Cs(edges.cs.CS_ARCH_X86,edges.cs.CS_MODE_64)
    md.detail = True
    left,right = [{i.address:i for i in md.disasm(data,start)} for start,data in ((s,a),(v,b))]
    fields = {s+i:rest for i,*rest in r.fields(e,s,len(a))}
    cold(e,t,f,left,right,fields,PROBE[3],NODE[3])
    cleanup(e,s,a,v,b,PROBE[4]+1-s,NODE[4]+1-v,0x3ddd030,"prepare_resize")
    inputs = sorted({0,1,2,3,7,8,14,15,16,28,MAX//2,MAX//2+1,MAX-1,MAX})
    cases = [(c,n) for c in inputs for n in inputs]
    for code,bounds in ((left,PROBE),(right,NODE)):
        entry,scan,done,panic,drop,join = bounds
        seen = set()
        for c,n in cases:
            result = trace(code,bounds,c,n,seen)
            if (c,n) in [(0,0),(7,0),(7,6),(7,7),(7,8),(0,MAX),(MAX,1)]:
                print(c,n,result)
        assert code[drop+5].mnemonic=="movabs" and code[drop+5].op_str=="rax, 0x8000000000000001"
        assert code[drop+15].mnemonic=="jmp" and code[drop+15].operands[0].imm == join
        for pc in sorted(seen | {drop,drop+5,drop+15}):
            i = code[pc]
            print(hex(pc),i.bytes.hex(),i.mnemonic,i.op_str)
        rejected = 0
        for pc in seen:
            changed = dict(code)
            # Flip a real memory displacement or branch condition where possible.
            i = code[pc]
            data = bytearray(i.bytes)
            if i.disp_size:
                data[i.disp_offset] ^= 8
            elif i.mnemonic.startswith("j"):
                data[i.imm_offset-1] ^= 1
            else:
                data[:] = b"\x90"*i.size
            changed.update((x.address,x) for x in md.disasm(bytes(data),pc))
            try:
                for c,n in cases:
                    trace(changed,bounds,c,n,set())
            except (AssertionError,KeyError):
                rejected += 1
            else:
                raise AssertionError(hex(pc))
        print("cases",len(cases),"overflow",sum(n>c for c,n in cases),
              "mutations rejected",rejected)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=r.root/"work") as tmp:
        edges.pair(*(r.build(Path(tmp)/n) for n in ("one","two")),inspect)
