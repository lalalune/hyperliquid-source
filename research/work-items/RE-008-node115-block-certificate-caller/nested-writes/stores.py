"""Static MOV slice data flow. No branch simulation or captured execution."""
from pathlib import Path
import sys, hashlib, json
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import v, digest, ops, inspect, capstone as cs

for start in [0x595fd20, 0x595f880, 0x595e5c0, 0x4e00160]:
    inspect(start, None)
assert ops[0x595f8a7].disp + 0x595f8ad == 0x64e64b0
for pc, operand in [(0x595fe98,'rdi, rbx'), (0x595fe9b,'0x595f880'),
                    (0x595fd98,'rdi, [rsp + 8]'), (0x595fda3,'0x595f880'),
                    (0x595f8c7,'0x4e00160'), (0x595f8b3,'0x595f947'),
                    (0x595f8d2,'0x595f989')]:
    assert ops[pc].op_str == operand

def le(n, width=8):
    return n.to_bytes(width, 'little')

def stores(lo, last, out, stack=None, regs=None, key=None):
    regs = dict(regs or {})
    memory = {'rsp':stack, 'rbx':out, 'r13':key}
    while lo <= last:
        i = ops[lo]
        lo += i.size
        assert i.mnemonic in ('mov','movups','movaps','movzx','movdqu')
        dst, src = i.operands
        def loc(op):
            assert not op.mem.index
            return memory[i.reg_name(op.mem.base)], op.mem.disp
        def reg(op):
            name = i.reg_name(op.reg)
            return {'eax':'al','esi':'sil','edx':'dx'}.get(name,name)
        if src.type == cs.CS_OP_MEM:
            buf, off = loc(src)
            val = buf[off:off+src.size]
        elif src.type == cs.CS_OP_IMM:
            val = le(src.imm, src.size)
        else:
            val = regs[reg(src)][:src.size]
        assert len(val) == src.size
        val = val.ljust(dst.size, b'\0')
        if dst.type == cs.CS_OP_REG:
            regs[reg(dst)] = val
        else:
            buf, off = loc(dst)
            assert 0 <= off <= len(buf)-dst.size
            buf[off:off+dst.size] = val

cases = bytearray()
for seed in range(256):
    def image(base):
        return bytearray((seed+base+13*i)%256 for i in range(72))
    words = [bytes(image(11)[i:i+8]) for i in range(0,32,8)]
    for case in range(11):
        dst = image(0)
        stack = image(75) + bytearray(184)
        stack[120:192] = image(150)
        if case < 6:
            pc = [0x595fd62,0x595fea5,0x595fe79,0x595f9dd,0x595fc53,0x595fc0b][case]
            stores(pc,pc,dst)
        elif case == 6:
            stores(0x595fead,0x595feb8,dst,regs=dict(zip(['rdi','rcx','r8'],words)))
        elif case == 7:
            stores(0x595fd6a,0x595fd87,dst,stack,dict(zip(['rcx','rax','rdi','r8'],words)))
            stores(0x595fef2,0x595ff64,dst,stack)
        elif case in (8,9):
            if case == 8:
                stores(0x595e7f5,0x595e7f8,stack,regs={'r14':words[0]})
                region = (0x595f947,0x595f980)
            else:
                stores(0x595e7e1,0x595e7e5,stack,regs={'rdx':le(123)})
                key = image(11)[:20]
                stores(0x4e00564,0x4e00570,stack,regs={'al':key[16:]},key=key)
                region = (0x595f989,0x595f9d6)
            stores(*region,dst,stack,{'al':stack[:1]})
        # Case 10 represents no commit on divergence.
        cases.extend(dst)
Path('work/i3926-stores').write_bytes(cases)
print(json.dumps(dict(target=digest, count=len(cases)//72, sha256=hashlib.sha256(cases).hexdigest())))
