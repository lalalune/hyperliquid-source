import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as target
class Mem:
    def __init__(self): self.data={}; self.writes=[]
    def read(self, addr, count):
        return int.from_bytes(bytes(self.data.get(addr+i,0) for i in range(count)),"little")
    def write(self, addr, count, value):
        value &= (1<<(8*count))-1; self.writes.append((addr,count,value))
        for i in range(count): self.data[addr+i]=(value>>(8*i))&0xFF
class T(unittest.TestCase):
    """decode and execute cvtsi2ss/cvttss2si/cvtss2si/cvtsd2si (F3/F2 0F 2A/2C/2D) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_cvtsi2ssfam(self):
        import struct
        ins=self.dec(bytes([0xF3,0x48,0x0F,0x2A,0xC8])); self.assertEqual(ins.op,"cvtsi2ss"); self.assertEqual(ins.size,5)
        m=self.machine(); m.xmm=[0]*16; m.regs[0]=(-7)&((1<<64)-1); m.xmm[1]=0xAAAAAAAAAAAAAAAA
        self.assertEqual(m.step(ins),ins.next)
        self.assertEqual(struct.unpack("<f",(m.xmm[1]&0xFFFFFFFF).to_bytes(4,"little"))[0],-7.0)
        self.assertEqual(m.xmm[1]>>32,0xAAAAAAAA)
        ins=self.dec(bytes([0xF3,0x48,0x0F,0x2C,0xC8])); self.assertEqual(ins.op,"cvttss2si")
        m.xmm[0]=struct.unpack("<I",struct.pack("<f",-3.75))[0]
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.regs[1],(-3)&((1<<64)-1))
        ins=self.dec(bytes([0xF2,0x48,0x0F,0x2D,0xC8])); self.assertEqual(ins.op,"cvtsd2si")
        m.xmm[0]=struct.unpack("<Q",struct.pack("<d",2.6))[0]
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.regs[1],3)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
