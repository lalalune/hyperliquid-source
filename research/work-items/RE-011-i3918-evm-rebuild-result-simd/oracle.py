"""Static instruction interpretation of one SSSE3 hex body; no target execution."""
import importlib.util
from pathlib import Path
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
BASE = Path(__file__).resolve().parents[1] / 'RE-011-i3918-evm-rebuild-result-hex/oracle.py'
spec = importlib.util.spec_from_file_location('scalar_oracle', BASE)
base = importlib.util.module_from_spec(spec); spec.loader.exec_module(base)

class Machine(base.Machine):
    def __init__(self, image, instructions, data, alignment=0):
        super().__init__(image, instructions, b'')
        self.input_start = 0x10000000 + alignment
        self.output_start = 0x40000000 + alignment
        self.input_end = self.input_start + len(data)
        self.output_end = self.output_start + 2 * len(data)
        self.reg.update(rdi=self.input_start, rsi=len(data), rdx=self.output_start, rbx=0xabcdeffedcba)
        self.mem.update({self.input_start+j:b for j,b in enumerate(data)})
        self.written = set()
    def canonical(self, n):
        return n if n.startswith('xmm') else super().canonical(n)
    def load(self, a, n):
        if any(lo <= a and a+n <= hi for lo,hi in [(self.input_start,self.input_end),
                (0x6ffffff8,0x70000000)]):
            assert all(a+j in self.mem for j in range(n)), ('uninitialized',hex(a),n)
            return int.from_bytes(bytes(self.mem[a+j] for j in range(n)), 'little')
        assert any(lo <= a and a+n <= hi for lo,hi in [(0x4503b0,0x4503c0),(0x455d40,0x455d50)]), ('read bounds',hex(a),n)
        return int.from_bytes(self.image.read(a,n),'little')
    def store(self, a, v, n):
        assert (self.output_start <= a and a+n <= self.output_end) or (a==0x6ffffff8 and n==8), ('write bounds',hex(a),n)
        if a != 0x6ffffff8:self.written.update(range(a,a+n))
        super().store(a,v,n)
    def run(self):
        pc=0x4ef75a0
        for _ in range(200000):
            i=self.ins[pc];self.trace.append(pc);op=i.mnemonic;a=i.operands;next_pc=pc+i.size
            if op in ['mov','movabs','movzx','movdqa','movdqu']:
                if op=='movdqa':
                    for o in a:
                        if o.type==X86_OP_MEM:assert self.address(i,o)%16==0
                self.put(i,a[0],self.get(i,a[1]))
            elif op=='lea':self.put(i,a[0],self.address(i,a[1]))
            elif op in ['pand','psrld','pshufb','punpcklbw','punpckhbw']:
                x=self.get(i,a[0]);y=self.get(i,a[1])
                if op=='pand':v=x&y
                elif op=='psrld':v=sum((((x>>(j*32))&0xffffffff)>>y)<<(j*32) for j in range(4))
                else:
                    xx=x.to_bytes(16,'little');yy=y.to_bytes(16,'little')
                    if op=='pshufb':z=bytes(0 if b&128 else xx[b&15] for b in yy)
                    else:
                        start=0 if op=='punpcklbw' else 8
                        z=bytes(b for j in range(start,start+8) for b in (xx[j],yy[j]))
                    v=int.from_bytes(z,'little')
                self.put(i,a[0],v)
            elif op in ['add','sub','and','xor','test','cmp','shr']:
                x,y=self.get(i,a[0]),self.get(i,a[1]);bits=a[0].size*8;mask=(1<<bits)-1
                if op=='add':v=x+y
                elif op in ['sub','cmp']:v=x-y
                elif op in ['and','test']:v=x&y
                elif op=='xor':v=x^y
                else:v=x>>y
                self.flags=((v&mask)==0,bool(v&(1<<(bits-1))),x<y)
                if op not in ['test','cmp']:self.put(i,a[0],v)
            elif op in ['je','jne','jmp']:
                z,_,_=self.flags
                if {'je':z,'jne':not z,'jmp':True}[op]:next_pc=a[0].imm
            elif op=='push':
                sp=self.reg['rsp']-8;self.store(sp,self.get(i,a[0]),8);self.reg['rsp']=sp
            elif op=='pop':
                sp=self.reg['rsp'];self.put(i,a[0],self.load(sp,8));self.reg['rsp']=sp+8
            elif op=='ret':
                assert self.reg['rsp']==0x70000000 and self.reg['rbx']==0xabcdeffedcba
                assert self.written==set(range(self.output_start,self.output_end))
                return bytes(self.mem[j] for j in range(self.output_start,self.output_end))
            elif op!='nop':raise AssertionError((hex(pc),op))
            pc=next_pc
        raise AssertionError('step limit')


class JoinedFormatter(base.Machine):
    """Prior MIT scalar evaluator extended at the real accelerated call boundary."""
    def __init__(self,image,instructions,child_instructions,data,feature=0x200):
        super().__init__(image,instructions,data,feature=feature)
        self.child_instructions=child_instructions;self.child_trace=set();self.input_length=len(data)
    def run(self):
        pc=0x58603e0
        for _ in range(200000):
            i=self.ins[pc];self.trace.append(pc);op=i.mnemonic;a=i.operands;next_pc=pc+i.size
            if op in ['mov','movabs','movzx']:self.put(i,a[0],self.get(i,a[1]))
            elif op=='lea':self.put(i,a[0],self.address(i,a[1]))
            elif op in ['add','sub','and','xor','test','cmp','shr']:
                x,y=self.get(i,a[0]),self.get(i,a[1]);bits=a[0].size*8;mask=(1<<bits)-1
                if op=='add':v=x+y
                elif op in ['sub','cmp']:v=x-y
                elif op in ['and','test']:v=x&y
                elif op=='xor':v=x^y
                else:v=x>>y
                self.flags=((v&mask)==0,bool(v&(1<<(bits-1))),x<y)
                if op not in ['test','cmp']:self.put(i,a[0],v)
            elif op in ['je','jne','jns','jmp']:
                z,s,_=self.flags
                if {'je':z,'jne':not z,'jns':not s,'jmp':True}[op]:next_pc=a[0].imm
            elif op=='push':
                sp=self.reg['rsp']-8;self.store(sp,self.get(i,a[0]),8);self.reg['rsp']=sp
            elif op=='pop':
                sp=self.reg['rsp'];self.put(i,a[0],self.load(sp,8));self.reg['rsp']=sp+8
            elif op=='call':
                dest=a[0].imm if a[0].type==X86_OP_IMM else self.address(i,a[0])
                args=tuple(self.reg.get(r,0) for r in ['rdi','rsi','rdx']);self.events.append((dest,args))
                if dest==0x64df480:ret=0x40000000 if self.allocate else 0
                elif dest==0x64dfa68:ret=0x200
                elif dest==0x4ef75a0:
                    pointer,length,destination=args
                    assert pointer==0x10000000 and length==self.input_length and destination==0x40000002
                    data=bytes(self.load(pointer+j,1) for j in range(length))
                    child=Machine(self.image,self.child_instructions,data)
                    result=child.run();self.child_trace.update(child.trace)
                    for j,value in enumerate(result):self.store(destination+j,value,1)
                    ret=0
                elif dest in [0x64df498,0x64df520]:raise Stop((dest,args))
                else:raise AssertionError(('unqualified call',hex(dest)))
                for r in ['rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11']:self.reg[r]=0x5c5c5c5c5c5c5c5c
                self.reg['rax']=ret
            elif op=='ret':
                assert self.reg['rsp']==0x70000000
                return
            elif op!='nop':raise AssertionError((hex(pc),op))
            pc=next_pc
        raise AssertionError('step limit')
