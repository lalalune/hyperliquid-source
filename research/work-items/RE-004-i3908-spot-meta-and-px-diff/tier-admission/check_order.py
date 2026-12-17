"""RE-004. Compare the portable caller with the matched Rust gate and tier."""
from collections import Counter
from pathlib import Path
import struct, subprocess as sp, sys, tempfile

here=Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0,str(here.parent/'tier-native'))
from prove import compile_pair, md, assets, elf, top


def blocks(start, spans):
    end=elf.ends[start]
    data=elf.read(start,end-start)
    ins={i.address:i for i in md.disasm(data,start)}
    assert sum(i.size for i in ins.values())==len(data)
    print('FDE',hex(start),hex(end),elf.sha(data))
    for lo,hi in spans:
        assert lo in ins and hi in ins
        for a,i in ins.items():
            if lo<=a<hi:
                print(hex(a),i.bytes.hex(),i.mnemonic,*([i.op_str] if i.op_str else []))
    return ins


def dispatch():
    for start,lo,lea,trigger,weight,store,call,limit,tick,tag,end in [
        (0x28946b0,0x2894aee,0x2894b06,0x2894bb8,0x2894c80,0x2894d3c,0x2894d54,0x2894d70,0x2894d8a,0x2894de6,0x2894df3),
        (0x517a670,0x517aabb,0x517aad8,0x517ab7a,0x517ac47,0x517ad03,0x517ad1b,0x517ad37,0x517ad51,0x517ada9,0x517adc0),
        (0x517b760,0x517bbab,0x517bbc8,0x517bc6a,0x517bd37,0x517bdf3,0x517be0b,0x517be27,0x517be41,0x517be99,0x517beb0)]:
        code=blocks(start,[(lo,end)])
        addr=lea+7+struct.unpack('<i',code[lea].bytes[-4:])[0]
        table=elf.read(addr,20)
        dest=[addr+off for off in struct.unpack('<5i',table)]
        print('dispatch',hex(addr),table.hex(),list(map(hex,dest)))
        weights=[int.from_bytes(code[d].bytes[-4:],'little') for d in dest[:4]]
        assert weights==[10,1,10,1] and code[dest[4]].bytes.hex()=='66c7038500'
        assert code[weight].op_str.endswith(', 0xa')
        assert code[store].op_str.endswith(', rsi' if start==0x28946b0 else ', rdi')
        assert code[call].op_str==('0x276d0f0' if start==0x28946b0 else '0x5b00f70')
        assert code[tick].op_str==('0x2891f50' if start==0x28946b0 else '0x5a01110')
        assert code[trigger].bytes==code[limit].bytes and code[tag].bytes.hex()=='66c703c800'
        ceiling=int.from_bytes(code[limit].bytes[2:],'little')
        assert ceiling==10**15
    resolver=blocks(0x3c43150,[(0x3c4315d,0x3c43191),(0x3c43272,0x3c43291)])
    assert resolver[0x3c4315d].bytes.hex()=='83fa32'
    assert elf.rel[0x64fb8f0]==0x38dfb50
    init=blocks(0x38dfb50,[(0x38dfba0,0x38dfc97)])
    assert init[0x38dfc66].op_str.endswith(', r15b')
    assert struct.unpack('<4Q',elf.read(0x458820,32))==(0,8,0,0)
    return weights,ceiling


def vectors(weights,ceiling):
    head=elf.read(0x454410,16)+elf.read(0x450a00,4)
    table=list(struct.iter_unpack('<QQ',elf.read(0x7bbf40,48)))
    default=int.from_bytes(elf.read(0x3d19a07,8),'little')
    def valid(x):
        return x<=ceiling and x%10**min(4,max(0,len(str(x))-5))==0
    def case(id,v,k,sel,route,px,lots,tr,oracle,owner):
        row=f'{owner.hex()} {id} {v} {k} {sel} {route} {px*10000} {lots*10**6} {tr*10000} {oracle}\n'
        final='ok' if valid(px) else 'limit'
        if not route and sel==4:
            return row,'85'
        if route and not valid(tr):
            return row,'trigger'
        if not lots:
            return row,final
        worst=max(oracle,px,tr if route else 0)
        if worst*lots>top//10:
            return row,'6d'
        if id==51:
            return row,'missing'
        factor=10 if route else weights[sel]
        # Market fixtures use exactly 100000 ticks. Ask advances one unit
        # at 90000 and bid aligns down at 110000 (../perp-wire-grid).
        eff=max(px,{2:110000,3:90001}.get(route,0))
        if id<50:
            k,v=(1 if id==0 else 3),id
        return row,(f'{owner.hex()} {k} {v} {factor} {eff} {worst} {lots}\n',final)
    for id in range(51):
        for v in (range(256) if id==50 else [0]):
            for k in ([2,3] if id==50 else [0]):
                key=id if id<50 else v
                base=next((c for t,c in table if key>=t),default)
                for owner,scale in [(head,3),(bytes(20),1)]:
                    for sel,route in [(0,0),(1,0),(2,0),(3,0),(4,1),(4,2),(4,3)]:
                        factor=10 if route else weights[sel]
                        price=1 if route>=2 else 100000
                        near=base*factor*scale//{2:110000,3:90001}.get(route,price)
                        for lots in (near-1,near,near+1):
                            yield case(id,v,k,sel,route,price,lots,100000,1,owner)
    for id in [0,49,50,51]:
        for k in [0,1]:
            for sel in range(5):
                for route,tr in [(0,0),(1,100001),(1,ceiling),(1,ceiling+1),(2,100000)]:
                    for px in (100000,100001,ceiling,ceiling+1):
                        for lots in (0,1,2,5000000):
                            for oracle in (1,top):
                                yield case(id,255,k,sel,route,px,lots,tr,oracle,bytes(20))


with tempfile.TemporaryDirectory(dir='work') as t:
    tmp=Path(t)
    cases=list(vectors(*dispatch()))
    native=compile_pair(tmp)
    lib=tmp/'target/debug'
    cmd=['rustc','--edition=2024','-O','--extern',f'node115_assets={lib}/libnode115_assets.rlib',
         '-L',f'dependency={lib}/deps',str(here/'run.rs'),'-o',str(tmp/'portable')]
    print(' '.join(cmd).replace(t,'TMP'))
    sp.run(cmd,check=True)
    inputs=''.join(r for r,_ in cases)
    calls=''.join(v[0] for _,v in cases if isinstance(v,tuple))
    replies=sp.check_output([native],text=True,input=calls)
    it=iter(replies.splitlines())
    results=sp.check_output([tmp/'portable'],text=True,input=inputs)
    counts=Counter()
    for (r,v),got in zip(cases,results.splitlines(),strict=True):
        if isinstance(v,tuple):
            status=next(it).split(maxsplit=3)[3]
            v=v[1] if status=='1a2' else status
        assert got==v,(r,v,got)
        counts[got.split()[0]]+=1
    assert next(it,None) is None
    print(len(cases),len(replies.splitlines()),counts)
    for s in [inputs,calls,replies,results]:
        print('sha256',elf.sha(s.encode()))
    for file in ['src/perp_notional.rs','src/perp_notional/tier.rs','tests/perp_tier.rs']:
        print(file,elf.sha((assets/file).read_bytes()))
