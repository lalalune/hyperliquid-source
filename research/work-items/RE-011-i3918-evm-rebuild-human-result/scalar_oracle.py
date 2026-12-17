"""Bounded Capstone scalar interpreter; no captured instructions execute natively."""
from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
MASK=(1<<64)-1
class Stop(Exception): pass
class Machine:
    def __init__(self,image,instructions,data,feature=1,allocate=True):
        self.image=image;self.ins={i.address:i for i in instructions};self.mem={};self.reg={};self.trace=[];self.events=[]
        self.feature=feature;self.allocate=allocate;self.flags=(False,False,False)
        self.write_reg('rdi',0x20000000,8);self.write_reg('rsi',0x10000000,8);self.write_reg('rdx',len(data),8)
        self.write_reg('rsp',0x70000000,8)
        for j,b in enumerate(data): self.mem[0x10000000+j]=b
    def canonical(self,n):
        for r in ['ax','bx','cx','dx','si','di','bp','sp']:
            if n in ['r'+r,'e'+r,r,r[0]+'l' if r in ['ax','bx','cx','dx'] else r+'l']:return 'r'+r
        if n.startswith('r'):return n.rstrip('dwb')
        raise AssertionError(n)
    def read_reg(self,n,size): return self.reg.get(self.canonical(n),0)&((1<<(size*8))-1)
    def write_reg(self,n,v,size):
        n=self.canonical(n); mask=(1<<(size*8))-1
        self.reg[n]=(v&mask) | ((self.reg.get(n,0)&(MASK^mask)) if size<4 else 0)
    def load(self,a,n):
        if a==0x64dfa60 and n==8:return 0x50000000
        if a==0x50000000 and n==8:return self.feature
        return int.from_bytes(bytes(self.mem[a+j] if a+j in self.mem else self.image.read(a+j,1)[0] for j in range(n)),'little')
    def store(self,a,v,n):
        assert 0x10000000<=a and a+n<0x80000000
        for j,b in enumerate((v&((1<<(8*n))-1)).to_bytes(n,'little')):self.mem[a+j]=b
    def address(self,i,o):
        m=o.mem
        base=(i.address+i.size if i.reg_name(m.base)=='rip' else self.read_reg(i.reg_name(m.base),8)) if m.base else 0
        index=self.read_reg(i.reg_name(m.index),8)*m.scale if m.index else 0
        return (base+index+m.disp)&MASK
    def get(self,i,o):
        if o.type==X86_OP_REG:return self.read_reg(i.reg_name(o.reg),o.size)
        if o.type==X86_OP_IMM:return o.imm
        return self.load(self.address(i,o),o.size)
    def put(self,i,o,v):
        if o.type==X86_OP_REG:self.write_reg(i.reg_name(o.reg),v,o.size)
        else:self.store(self.address(i,o),v,o.size)
    def run(self):
        pc=0x58603e0
        for _ in range(2000000):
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
                elif dest==0x64dfa68:ret=1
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
    def output(self):
        n=self.load(0x20000010,8)
        assert self.load(0x20000000,8)==n and self.load(0x20000008,8)==0x40000000
        return bytes(self.load(0x40000000+j,1) for j in range(n))
