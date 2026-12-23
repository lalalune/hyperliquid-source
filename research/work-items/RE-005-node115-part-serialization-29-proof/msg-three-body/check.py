"""Static byte provenance for the straight-line copies on each normal edge."""
import runpy
from pathlib import Path
from capstone import CS_OP_REG, CS_OP_IMM, CS_OP_MEM

b = runpy.run_path(str(Path(__file__).resolve().parents[1] / "msg-dispatch/check.py"))
va = 0x2e41660
assert b["destinations"][3] == 0x2b6b1b2
arm = b["dump"](0x2b6b354, b["caller"][0x4b4:0x4f9])
assert arm[0x2b6b394].mnemonic == "call" and arm[0x2b6b394].operands[0].imm == va
raw = b["target"](va, 0x2e41890)
target = b["dump"](va, raw)
section = b["compiled"]("decode_msg_three_body")
obj = b["dump"](0,section.data())
print("extent target/source",len(raw),len(section.data()))
roles = [0x2cd7d20] + [0x2cd7ac0]*5 + [0x2cd7ca0]
rel = {}
for (off,k,s,a),key in zip(b["fields"](section),
                          ["decode_row_address"]+["LT$u64$"]*5+["decode_u8_array"], strict=True):
    assert (k,a,s.name) == (9,-4,b["symbol"](key).name)
    assert obj[off-2].size == 6
    rel[off-2] = roles[len(rel)]
    print(hex(off),s.name)
sentinel = list((1).to_bytes(8,"little"))


def labels(n,start,count):
    return [f"{n}.{j}" for j in range(start,start+count)]


def trace(code, failure, reloc):
    # Stack offsets relative to the post-prologue rsp. No target code is run.
    mem = {}
    regs = {"rsi":["reader"]*8, "rdi":["out"]*8}
    pc = min(code)
    seen = set()
    n = 0
    aliases = dict(al="rax",eax="rax",ecx="rcx",edx="rdx",esi="rsi")

    def reg(r):
        name = i.reg_name(r)
        return aliases.get(name,name)

    def key(x):
        assert x.type == CS_OP_MEM and not x.mem.index
        base = reg(x.mem.base)
        assert base in ("rsp","rbx")
        if base == "rbx":
            assert regs[base] == ["out"]*8
        return base,x.mem.disp

    def read(x):
        if x.type == CS_OP_REG:
            return regs[reg(x.reg)][:x.size]
        if x.type == CS_OP_IMM:
            return list((x.imm % (1 << (8*x.size))).to_bytes(x.size,"little"))
        base,off = key(x)
        return [mem[base,off+j] for j in range(x.size)]

    while True:
        assert pc not in seen
        seen.add(pc)
        i = code[pc]
        op,args = i.mnemonic,i.operands
        pc += i.size
        if op == "ret":
            assert regs["rax"] == ["out"]*8 and n == min(failure,7)
            break
        if op in ("push","pop","sub","add"):
            assert op in ("push","pop") or i.op_str.startswith("rsp, ")
        elif op == "lea":
            assert reg(args[0].reg) == "rdi"
            base,off = key(args[1])
            assert base == "rsp"
            regs["rdi"] = [off]*8
        elif op == "call":
            dest = reloc[i.address] if reloc else args[0].imm
            assert dest == roles[n] and regs["rsi"] == ["reader"]*8
            off = regs["rdi"][0]
            n += 1
            for name in ("rax","rcx","rdx","rsi","rdi","xmm0","xmm1","xmm2","xmm3"):
                regs.pop(name,None)
            for j,v in enumerate(labels(n,0,40 if n==7 else 32)):
                mem["rsp",off+j] = v
        elif op.startswith("mov"):
            x,y = args
            data = read(y)
            if x.type == CS_OP_REG:
                regs[reg(x.reg)] = data+[0]*(max(8,x.size)-len(data))
            else:
                base,off = key(x)
                assert len(data) == x.size
                for j,v in enumerate(data):
                    mem[base,off+j] = v
        elif op == "cmp":
            assert read(args[0]) == labels(n,0,1)
            assert read(args[1]) == ([1] if n==7 else [18])
            unequal = (failure == n) != (n==7)
        elif op in ("jne","jmp"):
            if op=="jmp" or unequal:
                pc = args[0].imm
        else:
            raise AssertionError(op)
    output = {j:v for (base,j),v in mem.items() if base=="rbx"}
    if failure <= 7:
        expected = sentinel + labels(n,8 if n==7 else 0,32)
    else:
        expected = [0]*8 + labels(7,1,32) + sum((labels(k,8,8) for k in range(2,7)),[]) + labels(1,1,20)
    assert output == dict(enumerate(expected))
    return seen


for code,refs in [(target,{}),(obj,rel)]:
    covered = set()
    for branch in range(1,9):
        covered |= trace(code,branch,refs)
        print("failure" if branch<8 else "success",branch,"output bytes",40 if branch<8 else 100)
    assert covered == set(code)
    print("instructions",len(covered))
for site in [i.address for i in target.values() if i.mnemonic in ("call","jne")]+[0x2e41883]:
    data = target[site].bytes.copy()
    data[-1] ^= 1
    altered = {**target,site:next(b["md"].disasm(data,site))}
    try:
        for branch in range(1,9):
            trace(altered,branch,{})
    except (KeyError,AssertionError):
        print(hex(site),"mutation rejected")
    else:
        raise AssertionError(site)
