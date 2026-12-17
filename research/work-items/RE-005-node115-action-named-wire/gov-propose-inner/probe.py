"""Follow inner value writers, including those below field wrappers."""
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, 'tools')
import re015_signed_action_rmp_115 as r


class Trace(r.sa_CaseMachine):
    def transfer(self, target, call, va):
        if call and target in (r.sa_WS, r.sa_U64):
            if target == r.sa_WS:
                value = 's'+bytes(self.load(self.regs[6]+i,1) for i in range(self.regs[2])).hex()
            else:
                value = 'u'+str(self.regs[2])
            self.trace.append((va-5, self.load(r.SER_AT+16,8), value))
            if len(self.trace) == self.stop:
                return self.fault(target)
        return super().transfer(target, call, va)


def replay(body, helpers, fixtures, mutations):
    image = r.Image(Path('artifacts/node/115/hl-node').read_bytes())
    print('RE-005 #115', r.SHA256)
    ext = dict(r.fde_rows(image,[body,r.sa_WS,r.sa_U64,r.sa_UINT,r.sa_CHAIN,*helpers]).values())
    for start,end in ext.items():
        print('fde',hex(start),hex(end),end-start,hashlib.sha256(image.code(start,end-start)).hexdigest())

    def run(c, stop=0, override=None):
        m = Trace(image,override)
        m.extents, m.trace, m.stop = ext, [], stop
        got = r.sa_run_case(m,c)
        assert not got['panic'] and got['regs_ok'] and got['st_same'] and got['tail_clean']
        assert got['ret']==r.OUT_AT and got['ptr']==r.BUF_AT and not got['stubs']
        return got['out'], got['result'], m.trace

    sites = set()
    for mode in (0,1):
        for k, (name, st, data, real) in enumerate(fixtures()):
            strings = b'type'+name+data
            c = dict(body=body, st=bytes(st), strs=strings.ljust(r.STR_SIZE,b'\0'),
                     tag=b'type',variant=name,tag_at=0,variant_at=4,map=mode,
                     prefix=b'XYZ',room=0,ser_tail=bytes(8),fault=None,real=real)
            wire,status,trace = run(c)
            assert status == r.sa_OK_TRIPLE.to_bytes(8,'little')+b'\x5a'*16
            assert run(dict(c,room=1024)) == (wire,status,trace)
            print('wire', mode,k,wire.hex())
            for j,(va,n,arg) in enumerate(trace,1):
                sites.add(va)
                prefix,error,calls = run(c,j)
                assert calls==trace[:j] and prefix==wire[:n]
                assert error==b''.join(x.to_bytes(8,'little') for x in (r.sa_ERR_TAG,*r.FAULT[:2]))
                print('stop',j,n,arg,error.hex())
    for va in sorted(sites):
        print('call',hex(va),image.code(va,12).hex())
    for va,byte,stop in mutations:
        assert run(c,stop,{va:byte}) != run(c,stop)
        print('detected',hex(va),image.code(va,1).hex(),hex(byte),stop)


def proposals():
    for k,nonce in enumerate([0,127,128,255,256,65535,65536,2**32-1,2**32,2**64-1]):
        st = bytearray(r.sa_ST_SIZE)
        title = b'T'*(31+k%2)
        desc = b'D'*(k%3)
        for off,pos,n in [(0,14,len(title)),(24,14+len(title),len(desc))]:
            for i,v in enumerate([n,r.STR_AT+pos,n]):
                r.put(st,off+i*8,8,v)
        if k:
            st[48:80] = bytes([k])+bytes(30)+bytes([k if k%2 else 0])
        r.put(st,80,8,nonce)
        st[88:90] = bytes([k%4,(k+1)%4])
        yield b'govPropose',st,title+desc,(0x245a590,)


if __name__=='__main__':
    replay(0x2407d40,[0x245a590,r.sa_HU64],proposals,
           [(0x2407fa0,0x48,0),(0x2459669,0x74,0),(0x2459681,0x74,8)])
