import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re007_oracle_dispatch_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute paddusb/paddusw/paddsb/paddsw (66 0F DC/DD/EC/ED) (Intel SDM Vol. 2). This decoder knew none of it."""
    def dec(self, code):
        data=bytes(code)+b"\x90"*16
        return target.decode(lambda va,n: data[:n], 0x1000)
    def machine(self):
        m=object.__new__(target.Machine)
        m.regs=[0]*16; m.memory=Mem()
        m.cf=m.zf=m.sf=m.of=m.pf=m.af=False; m.intercepts={}; m.if_=True; m.df=False
        def _push(v,width=8):
            m.regs[4]=(m.regs[4]-width)&((1<<64)-1); m.memory.write(m.regs[4],width,v)
        m.push=_push
        def _addr(operand):
            _,base,index,scale,disp,_=operand
            v=disp+(m.regs[base] if base is not None else 0)+(m.regs[index]*scale if index is not None else 0)
            return v&((1<<64)-1)
        def _get(operand,width):
            if operand[0]=="r": return m.regs[operand[1]]&((1<<(8*width))-1)
            if operand[0]=="h": return m.regs[operand[1]]>>8&0xFF
            if operand[0]=="i": return operand[1]&((1<<(8*width))-1)
            return m.memory.read(_addr(operand),width)
        def _put(operand,width,value):
            value&=(1<<(8*width))-1
            if operand[0]=="h":
                m.regs[operand[1]]=(m.regs[operand[1]]&~0xFF00)|value<<8; return
            if operand[0]=="r":
                if width>=4: m.regs[operand[1]]=value
                else: m.regs[operand[1]]=(m.regs[operand[1]]&~((1<<(8*width))-1))|value
                return
            m.memory.write(_addr(operand),width,value)
        m.address=_addr; m.get=_get; m.put=_put
        def _add_sub(left,right,carry,width,subtract):
            mask=(1<<(8*width))-1
            if subtract:
                result=(left-right-carry)&mask; m.cf=left<right+carry
                m.of=bool((left^right)&(left^result)&(1<<(8*width-1)))
            else:
                total=left+right+carry; result=total&mask; m.cf=total>mask
                m.of=bool(~(left^right)&(left^result)&(1<<(8*width-1)))
            m.zf=result==0; m.sf=bool(result&(1<<(8*width-1)))
            m.pf=bin(result&0xFF).count("1")%2==0
            return result
        m.add_sub=_add_sub
        def _pop(width=8):
            v=m.memory.read(m.regs[4],width); m.regs[4]=(m.regs[4]+width)&((1<<64)-1); return v
        m.pop=_pop
        return m
    def test_paddsat(self):
        m=self.machine(); m.xmm=[0]*16
        m.xmm[0]=0xFF01; m.xmm[1]=0x0203
        ins=self.dec(bytes([0x66,0x0F,0xDC,0xC1])); self.assertEqual(ins.op,"paddusb"); m.step(ins)
        self.assertEqual(m.xmm[0]&0xFFFF,0xFF04)
        m.xmm[0]=0x7F80; m.xmm[1]=0x0101
        ins=self.dec(bytes([0x66,0x0F,0xEC,0xC1])); self.assertEqual(ins.op,"paddsb"); m.step(ins)
        self.assertEqual(m.xmm[0]&0xFFFF,0x7F81)
        m.xmm[0]=0xFFFF; m.xmm[1]=2
        ins=self.dec(bytes([0x66,0x0F,0xDD,0xC1])); self.assertEqual(ins.op,"paddusw"); m.step(ins)
        self.assertEqual(m.xmm[0]&0xFFFF,0xFFFF)
        m.xmm[0]=0x8000; m.xmm[1]=0xFFFF
        ins=self.dec(bytes([0x66,0x0F,0xED,0xC1])); self.assertEqual(ins.op,"paddsw"); m.step(ins)
        self.assertEqual(m.xmm[0]&0xFFFF,0x8000)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
