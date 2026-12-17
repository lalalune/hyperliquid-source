"""Observe the unfinished 72-byte vector before either position diagnostic."""
import sys
from pathlib import Path
from unittest.mock import patch

parent = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(parent/'payment-reset'), str(parent/'owner-clock')]
import join as j
from join import serial, s, x, t
import clock

single, replay, fragment = j.payment, serial.replay, t.fragment


class Observed(Exception):
    pass


def run(words, mode, size, kind, edits=None):
    bucket = []
    def gate(cpu, pc, *args):
        if pc == 0x2bdfbb8:
            _, taken, q = clock.enter(cpu, words, 1000, 0)
            assert taken
            bucket.append(q)
            cpu.calls[0x5c842e0] = lambda c: None
            cpu.memory.put_bytes(t.STACK+0x300, bytes(12))
            fragment(cpu, 0x2bdfb53, (0x2bdfb78,))
        return fragment(cpu, pc, *args)

    def pending(outer, key, flags, fault, changes):
        data = []
        def extend(view, k, delta, finish):
            account = s.account(0)
            slots = [s.pos_base(0)+72*i for i in (4,0,1,2,3)]
            def observe(cpu, ins, result):
                pc, m, r = ins.va, cpu.memory, cpu.regs
                if pc == 0x2bdfdaf:
                    finish(cpu, ins, result)
                    for off, val in [(16,4),(24,5),(32,4+int(size!=0))]:
                        m.write(account+off,8,val)
                    for i, (asset, qty) in enumerate(zip((0,1,2,3,6),(2,-3,size,1,2))):
                        for h, v in enumerate((asset,(1<<32)|(flags^(i%2)),100+i,qty,5,s.MAX-1,s.MIN+1)):
                            m.write(slots[i]+8*h,8,v)
                if pc in (0x391419f,0x2bdfea4):
                    raise AssertionError('unexpected return')
                if pc not in (0x4205d91,0x4205d82):
                    return
                assert pc == {1:0x4205d91,2:0x4205d82}[fault]
                out = r[x.RSP]+0x40
                ptr, n = m.read(out+8,8), m.read(out+16,8)
                assert m.read(out,8)==4 and n==2+int(size!=0)
                data.extend([n,m.read(account+72,8)])
                for slot in slots:
                    data.extend(m.read(slot+h,8) for h in (16,32,40,48))
                for i in range(n):
                    at = ptr+72*i
                    assert m.bytes_at(at+40,20)==bytes([1])*20
                    data.extend(m.read(at+h,8) for h in range(0,40,8))
                    data.extend(m.read(at+h,4) for h in (60,64,68))
                raise serial.Done
            replay(view,k,delta,observe)
            raise Observed
        with patch.object(serial,'replay',extend):
            try:
                single(outer,key,flags,fault,changes)
            except Observed:
                pass
        assert data
        return data, []
    with patch.object(s,'STAMP',words), patch.object(t,'fragment',gate), patch.object(j,'payment',pending):
        rows = j.run(0,mode,0,kind,edits)
    return [*words,mode,size,kind,*bucket,*rows[4:]]


if __name__ == '__main__':
    for words in [(1970<<13|17,1,1),(1970<<13|31,1,999999),
                  (2024<<13|366<<4|13,86399,1000111111)]:
        for mode in range(2):
            for size in (0,1,-2):
                for kind in (1,2):
                    print(*run(words,mode,size,kind))
    for va,old,new in [(0x420583a,0x6c,0x68),(0x4205843,0xd0,0xc0),(0x420579f,24,32)]:
        assert t.img.blob[t.img.offset(va)]==old
        good=run(words,1,-2,2)
        bad=run(words,1,-2,2,{va:new})
        assert good!=bad
        print('detected',hex(va),[(i,a,b) for i,(a,b) in enumerate(zip(good,bad)) if a!=b])
