"""Intercept the residual helper before either zero-divisor instruction."""
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'payment-reset'))
import join as j
from join import serial, s, x, t

single = j.payment
replay = serial.replay
secondary = s.BASE+0x400
row = secondary+0x100


class Division(Exception):
    pass


def run(value, mode, stop, changes=None):
    seen = []
    def payment(outer, key, flags, fault, edits):
        index = len(seen)
        seen.append(index)
        data = []
        def extend(view, k, delta, finish):
            def observe(cpu, ins, result):
                pc, m, r = ins.va, cpu.memory, cpu.regs
                pos = s.pos_base(0)
                if pc == 0x2bdfdaf:
                    finish(cpu, ins, result)
                    m.write(pos+12,4,int(index != stop))
                    m.write(row+8,8,value)
                    m.write(row+0x30,4,7)
                if pc == 0x44831a0:
                    assert index == stop and r[x.RDX] == r[x.RCX] == 0
                    assert m.bytes_at(r[x.RSI],20) == bytes([1])*20
                if pc in (0x44833fd,0x44833d6,0x2bdfea4):
                    failed = pc != 0x2bdfea4
                    assert failed == (index == stop), 'guard'
                    data.extend([int(failed),m.read(s.account(0)+72,8),
                                 *(m.read(pos+h,8) for h in (16,32,40,48)),
                                 m.read(s.TOTALS+8,8),m.read(s.CH+0x138,8),
                                 m.read(row+0x30,4),m.read(secondary+0x48,8)])
                    if failed:
                        assert pc == (0x44833fd if value < 2**32 else 0x44833d6)
                        assert r[x.RCX] == 0
                        print('stop',index,hex(pc),*data)
                        raise Division
                    finish(cpu, ins, result)
            return replay(view, k, delta, observe)
        with patch.object(serial,'replay',extend):
            try:
                _, vector = single(outer,key,flags,fault,edits)
            except Division:
                vector = []
        assert data
        return data, vector
    with patch.object(j,'payment',payment):
        result = j.run(0,mode,stop,0,changes)
    assert len(seen) == min(stop+1,2)
    return [value,mode,stop,*result[4:]]


if __name__ == '__main__':
    for value in (1234,2**32-1,2**32,2**63):
        for mode in range(2):
            for stop in (0,1,2):
                print(*run(value,mode,stop))
    for addr,value in [(0x44832f3,1234),(0x44832e0,2**32)]:
        assert t.img.blob[t.img.offset(addr)] == 0x30
        bad = run(value,1,1,{addr:0x34})
        good = run(value,1,1)
        assert bad != good
        print('detected',hex(addr),*bad)
