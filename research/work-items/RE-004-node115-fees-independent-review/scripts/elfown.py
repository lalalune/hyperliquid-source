"""Own ELF/eh_frame reader for the review (no repository code imported)."""
import struct, bisect
P='artifacts/node/115/hl-node'
class Elf:
    def __init__(s,path=P):
        d=s.d=open(path,'rb').read()
        assert d[:4]==b'\x7fELF' and d[4]==2
        shoff,=struct.unpack_from('<Q',d,0x28); n,=struct.unpack_from('<H',d,0x3c); sx,=struct.unpack_from('<H',d,0x3e)
        S=[struct.unpack_from('<IIQQQQIIQQ',d,shoff+64*i) for i in range(n)]
        st=S[sx][4]
        s.sec={}
        for h in S:
            e=d.index(b'\0',st+h[0]); s.sec[d[st+h[0]:e].decode()]=dict(type=h[1],flags=h[2],addr=h[3],off=h[4],size=h[5])
        s.alloc=sorted([(v['addr'],v['addr']+v['size'],v['off'],k) for k,v in s.sec.items() if v['flags']&2 and v['type']!=8])
        s.rela={}
        for k in ('.rela.dyn','.rela.plt'):
            v=s.sec[k]
            for o in range(v['off'],v['off']+v['size'],24):
                a,i,ad=struct.unpack_from('<QQq',d,o); s.rela[a]=(i&0xffffffff,i>>32,ad)
        s.dynsym=[]
        v=s.sec['.dynsym']; ds=s.sec['.dynstr']['off']
        for o in range(v['off'],v['off']+v['size'],24):
            nm,=struct.unpack_from('<I',d,o); s.dynsym.append(d[ds+nm:d.index(b'\0',ds+nm)].decode())
    def where(s,a):
        for lo,hi,off,k in s.alloc:
            if lo<=a<hi: return k
        for k in ('.bss','.tbss'):
            v=s.sec[k]
            if k=='.bss' and v['addr']<=a<v['addr']+v['size']: return k
        return None
    def rd(s,a,n):
        for lo,hi,off,k in s.alloc:
            if lo<=a and a+n<=hi: return s.d[off+a-lo:off+a-lo+n]
        return None
    def ptr(s,a):
        "8-byte slot after relocation: ('addr',x)|('sym',name)|('raw',x)"
        r=s.rela.get(a)
        if r:
            t,i,ad=r
            if t==8: return ('addr',ad)
            return ('sym',s.dynsym[i]) if ad==0 else ('sym',s.dynsym[i]+'+%d'%ad)
        b=s.rd(a,8)
        return ('raw',struct.unpack('<Q',b)[0]) if b else None
    def fdes(s):
        "list of (start,end,fde_addr,cie_addr,lsda or None)"
        v=s.sec['.eh_frame']; d=s.d; o=v['off']; base=v['addr']-v['off']; end=o+v['size']; out=[]; cies={}
        def uleb(p):
            r=sh=0
            while 1:
                b=d[p]; p+=1; r|=(b&127)<<sh; sh+=7
                if not b&128: return r,p
        def enc(e,p):
            if e==0xff: return None,p
            f=e&0xf; at=p+base
            if f in(0xb,): x,=struct.unpack_from('<i',d,p); p+=4
            elif f==0x3: x,=struct.unpack_from('<I',d,p); p+=4
            elif f in(0,4,0xc): x,=struct.unpack_from('<Q',d,p); p+=8
            else: raise ValueError(hex(e))
            if x and e&0x70==0x10: x+=at
            return x,p
        while o<end:
            L,=struct.unpack_from('<I',d,o)
            if L==0: break
            idp=o+4; I,=struct.unpack_from('<I',d,idp)
            if I==0:
                p=idp+4+1; z=d.index(b'\0',p); aug=d[p:z].decode(); p=z+1
                _,p=uleb(p)
                while d[p]&128:p+=1
                p+=1
                _,p=uleb(p)
                R=0;Ls=0xff;pers=None
                if aug[:1]=='z':
                    _,p=uleb(p)
                    for c in aug[1:]:
                        if c=='R': R=d[p];p+=1
                        elif c=='L': Ls=d[p];p+=1
                        elif c=='P':
                            e=d[p];p+=1; pers,p=enc(e,p)
                cies[o]=(aug,R,Ls,pers)
            else:
                c=idp-I; aug,R,Ls,pers=cies[c]
                p=idp+4; st,p=enc(R,p); f=R&0xf
                ln,=struct.unpack_from('<I' if f in(0xb,3) else '<Q',d,p); p+=4 if f in(0xb,3) else 8
                ls=None
                if aug[:1]=='z':
                    al,p=uleb(p)
                    if 'L' in aug: ls,_=enc(Ls,p)
                out.append((st,st+ln,o+base,c+base,ls or None))
            o+=4+L
        return sorted(out)
