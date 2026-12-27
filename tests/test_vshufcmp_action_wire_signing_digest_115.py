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
    """decode and execute vshufps/vshufpd/vcmpps/vcmppd imm8 (VEX.128 0F C6/C2) (Intel SDM Vol. 2). This decoder knew none of it."""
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
    def test_vshufcmp(self):
        import struct
        m=self.machine(); m.xmm=[0]*16
        # VEX2 C5 F0 C6 C8 1B: vvvv=~2 -> src1=xmm2? use C5 F8: vvvv=~1 src1=xmm1
        ins=self.dec(bytes([0xC5,0xF0,0xC6,0xD0,0xE4])); self.assertEqual(ins.op,"vshufps"); self.assertEqual(ins.size,5)
        m.xmm[1]=0x44444444333333332222222211111111; m.xmm[0]=0x88888888777777776666666655555555
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.xmm[2],0x88888888777777772222222211111111)
        ins=self.dec(bytes([0xC5,0xF0,0xC2,0xD0,0x01])); self.assertEqual(ins.op,"vcmpps")
        m.xmm[1]=int.from_bytes(struct.pack("<4f",1.0,3.0,2.0,4.0),"little")
        m.xmm[0]=int.from_bytes(struct.pack("<4f",2.0,2.0,2.0,2.0),"little")
        self.assertEqual(m.step(ins),ins.next); self.assertEqual(m.xmm[2],0x00000000FFFFFFFF)
    def test_int3_still_decodes(self):
        self.assertEqual(self.dec(b"\xcc").op,"int3")
if __name__=="__main__": unittest.main()
