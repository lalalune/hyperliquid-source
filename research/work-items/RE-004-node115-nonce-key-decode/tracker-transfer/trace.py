"""Propagate distinct byte origins through selected success-path moves."""
import capstone as cs
import hashlib, json, sys
from pathlib import Path

assert __debug__
elf = Path(sys.argv[1]).read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(elf) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(cs.__version__, sha(elf))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for line in Path('work/l1-transfer.fde').read_text().splitlines():
    a,b = [int(v,16) for v in line.split('pc=')[1].split('..')]
    body = elf[a-4096:b-4096]
    print(line,b-a,sha(body))
    for i in md.disasm(body,a):
        code[i.address] = i
    assert i.address+i.size == b

mem = {}
reg = {'rsp':0,'r14':0x10000}
def store(addr, values):
    mem.update(enumerate(values,addr))

def load(addr,n):
    return [mem[x] for x in range(addr,addr+n)]

def run(pc,end,returns=None):
    while pc < end:
        i = code[pc]
        print(hex(pc),i.bytes.hex(),i.mnemonic,i.op_str)
        pc += i.size
        ops = i.operands
        name = i.reg_name
        def addr(o):
            assert not o.mem.index
            return reg[name(o.mem.base)] + o.mem.disp
        if i.mnemonic == 'lea':
            reg[name(ops[0].reg)] = addr(ops[1])
        elif i.mnemonic.startswith('mov'):
            d,s = ops
            if s.type == cs.CS_OP_MEM:
                value = load(addr(s),s.size)
            elif s.type == cs.CS_OP_REG:
                value = reg[name(s.reg)]
            else:
                value = s.imm
            if d.type == cs.CS_OP_MEM:
                assert len(value) == d.size
                store(addr(d),value)
            else:
                reg[name(d.reg)] = value
        elif i.mnemonic == 'call':
            if ops[0].type == cs.CS_OP_MEM:
                assert name(ops[0].mem.base)=='rip' and pc+ops[0].mem.disp==0x64df508
                store(reg['rdi'],load(reg['rsi'],reg['edx']))
            else:
                target,values = returns
                assert ops[0].imm == target
                store(reg['rdi'],values)
            for k in ['rax','rcx','rdx','rsi','rdi','edx',*[f'xmm{x}' for x in range(16)]]:
                reg.pop(k,None)
        else:
            assert i.mnemonic in ('cmp','je','jne','test','jmp')
    assert pc == end

fields = ['main','extra','reverse','nonce','pending']
edges = [(0x1afd,0x1b2d,0x1e363c0),(0x21b5,0x2239,0x1e2c090),
         (0x2362,0x23ea,0x1e30f40),(0x2a53,0x2ad2,0x1e2e860),
         (0x2e7f,0x2ef7,0x1e33cd0)]
base = 0x1ed0000
expected = list(range(360))
for k,(lo,hi,target) in enumerate(edges):
    run(base+lo,base+hi,(target,expected[k*72:k*72+72]))
    if k==0:
        run(base+0x1be4,base+0x1c38)
run(base+0x2f93,base+0x3125)
assert load(0x578,360)==expected
run(base+0x1b6b,base+0x1ba5)
run(base+0x1bcf,base+0x1bdf)
run(base+0x2146,base+0x218a)
output = load(0x10000,360)
assert output==expected
for pc,end,dst in [(0x1d81d54,0x1d81db2,0x2de0),(0x1f2c2f5,0x1f2c342,0x5c30)]:
    mem.clear()
    reg.clear()
    reg.update(rsp=0,rbp=-1)
    run(pc,end,(0x1ed1180,output))
    assert load(dst,360)==expected
    print(json.dumps(dict(caller=hex(pc),offsets={f:hex(dst+72*k) for k,f in enumerate(fields)},
                          compared=360,differences=0)))
for k in range(4):
    bad = output.copy()
    j = 72*k
    bad[j:j+144] = bad[j+72:j+144]+bad[j:j+72]
    assert sum(a!=b for a,b in zip(bad,expected))==144
print('4 adjacent swaps detected, 144 displaced bytes each')
