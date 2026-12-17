"""Extend payment-reset at the account input and vector return boundaries."""
import sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'payment-reset'))
import join as j
from join import serial, s, x, sp, t

replay = serial.replay
single = j.payment


class Returned(Exception):
    pass


def run(a, b, mode, changes=None):
    def pair(outer, key, flags, fault, edits):
        data, vector, chosen = [], [], []
        def extend(view, k, delta, finish):
            def observe(cpu, ins, result):
                pc, m, r = ins.va, cpu.memory, cpu.regs
                account = s.account(0)
                slots = [s.pos_base(0)+288, s.pos_base(0)]
                totals = [s.TOTALS+64, s.TOTALS]
                if pc == 0x2bdfdaf:
                    finish(cpu, ins, result)
                    for base in (account, s.CH+0xf0):
                        m.write(base+16, 8, 4)
                        m.write(base+24, 8, 2)
                    m.write(account+32, 8, 2)
                    for i, size in enumerate((a, b)):
                        words = [i, (1<<32) | ((flags>>i)&1), 100+i, size, 5, s.MAX-1, s.MIN+1]
                        for h, word in enumerate(words):
                            m.write(slots[i]+8*h, 8, word)
                        m.write(totals[i], 8, i)
                        m.write(totals[i]+8, 8, 1<<63)
                if pc == 0x4205370:
                    # Replace the single-record return check after argument validation.
                    def step(row):
                        observe(cpu, row, result)
                        return serial.step(cpu, row)
                    cpu.step = step
                if pc == 0x3cd25c0:
                    assert r[x.RSI] == account
                    chosen.append(r[x.RDX])
                if pc == 0x4203e80:
                    assert r[x.R15] == slots[chosen[0]]+8
                if pc == 0x4206ff2:
                    assert r[x.RAX] == totals[chosen[0]]+8
                if pc != 0x2bdfea4:
                    return
                out = sp+0x3f0
                assert r[x.RAX] == out and r[x.RSP] == sp
                assert m.read(out+16,8) == 2 and len(chosen) <= 1
                vector.append(m.bytes_at(out,24))
                data.extend([chosen[0] if chosen else -1, m.read(account+72,8), m.read(s.CH+0x138,8)])
                for i in range(2):
                    addr = m.read(out+8,8)+72*i
                    assert m.bytes_at(addr+40,20) == bytes([1])*20
                    assert m.bytes_at(addr+60,12) == m.bytes_at(s.TIME,12)
                    data.extend(m.read(addr+h,8) for h in range(0,40,8))
                    data.extend(m.read(slots[i]+h,8) for h in (16,32,40,48))
                    data.append(m.read(totals[i]+8,8))
                raise serial.Done
            replay(view, k, delta, observe)
            raise Returned
        with patch.object(serial, 'replay', extend):
            try:
                single(outer, key, flags, fault, edits)
            except Returned:
                pass
        assert vector
        return data, vector
    with patch.object(j,'payment',pair):
        return [a,b,mode,*j.run(0,mode,2,0,changes)[4:]]


if __name__ == '__main__':
    for a,b in [(3,1),(2,2),(1,3),(2,-1),(-2,2),(-1,-2)]:
        for mode in range(4):
            print(*run(a,b,mode))
    for va, old, new, sizes in [(0x4205bf1,0x73,0x77,(2,2)), (0x447745f,1,0,(1,3))]:
        assert t.img.blob[t.img.offset(va)] == old
        good = run(*sizes, 1)
        bad = run(*sizes, 1, {va:new})
        assert good[4] != bad[4]
        print('detected',hex(va),old,new,good[4],bad[4])
