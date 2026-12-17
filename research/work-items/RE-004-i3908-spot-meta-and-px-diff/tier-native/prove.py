"""RE-004 offline tier and dual gate placement. Run at checkout root."""
from pathlib import Path
import json, struct, sys, tempfile
import subprocess as sp

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0,str(here.parent/'perp-notional-gates'))
import importlib.util
spec=importlib.util.spec_from_file_location('gates',here.parent/'perp-notional-gates'/'prove.py')
gates=importlib.util.module_from_spec(spec)
spec.loader.exec_module(gates)
from check import elf, md, assets, trace

va = 0x3d19870
slots = [0x64e5ae8,0x64e6dc0,0x7bbf60,0x7bbf50,0x7bbf40,0x64768a8,0x64df830]
offsets = [39,132,360,372,384,535,541]
top = 2**64-1


def compile_pair(tmp):
    for name in ['tier','gate']:
        src = (here/'tier.rs' if name=='tier' else gates.here/'gate.rs').read_text()
        if name=='gate':
            src = src.replace('&u64','&tier::Meta').replace('pub fn gate','pub unsafe fn gate')
        (tmp/f'{name}.rs').write_text(src)
        cmd = ['rustc','-O','--edition=2024','-Coverflow-checks=yes','--crate-type=rlib',
               '--emit=obj,link',name+'.rs']
        if name=='gate':
            cmd += ['--extern','tier=libtier.rlib']
        print(*cmd,elf.sha(src.encode()))
        builds = []
        for _ in range(2):
            sp.run(cmd,cwd=tmp,check=True)
            builds.append([(tmp/file).read_bytes() for file in (name+'.o','lib'+name+'.rlib')])
        assert builds[0]==builds[1]
        obj = builds[0][0]
        print('twice',name,elf.sha(obj))
        raw = elf.section(obj,'.text.'+name)
        if name=='tier':
            compare(obj,raw,tmp)
        else:
            assert raw.hex()==(gates.here/'gate.hex').read_text().strip()
            for dest in gates.targets:
                assert gates.place(raw,dest,gates.places)==elf.read(dest,223)
                print('gate',hex(dest),elf.sha(raw),hex(elf.rel[gates.places[0]]))
    lib = tmp/'target/debug'
    for cmd in [['cargo','build','--offline','--locked','--quiet','--manifest-path',
                 str(assets/'Cargo.toml'),'--target-dir',str(tmp/'target')],
                ['rustc','-O','--edition=2024','--extern',f'gate={tmp}/libgate.rlib',
                 '--extern',f'tier={tmp}/libtier.rlib','--extern',f'node115_assets={lib}/libnode115_assets.rlib',
                 '-L',f'dependency={lib}/deps','-L',str(tmp),str(here/'run.rs'),'-o',str(tmp/'run')]]:
        print(' '.join(cmd).replace(str(tmp),'TMP'))
        sp.run(cmd,check=True)
    exe=tmp/'run'
    binary=exe.read_bytes()
    rel={a:x for a,t,x in struct.iter_unpack("<QQq",elf.section(binary,".rela.dyn")) if t==8}
    syms={r[3]:(int(r[0],16),int(r[1],16)) for line in sp.check_output(
        ["nm","-S",exe],text=True).splitlines() if len(r:=line.split())==4}
    for name,fields,callees in [('gate',gates.offsets,['tier']),('tier',offsets,['special','resolve'])]:
        start,n=syms[name]
        section,=[s for s in elf.sections(binary) if s['name']=='.text']
        pos=section['offset']+start-section['address']
        code=bytearray(binary[pos:pos+n])
        for i,o in enumerate(fields):
            addr=start+o+4+struct.unpack_from('<i',code,o)[0]
            if i<len(callees):
                assert rel[addr]==syms[callees[i]][0]
            code[o:o+4]=bytes(4)
        raw=elf.section((tmp/(name+'.o')).read_bytes(),'.text.'+name)
        assert code==raw
        print('linked',name,n,callees,elf.sha(code))
    return exe


def compare(obj,raw,tmp):
    trace(va,va+545,[])
    assert elf.rel[0x64e4e88]==va
    for slot,dest in zip([slots[0],slots[1],slots[-1]],[0x421a520,0x3c43150,0x1680c10]):
        assert elf.rel[slot]==dest
        print('GOT',hex(slot),hex(dest),hex(elf.ends[dest]))
    assert elf.read(elf.rel[slots[5]],19)==b'l1/src/perp_meta.rs'
    assert struct.unpack('<QII',elf.read(slots[5]+8,16))==(19,163,38)
    lines=sp.check_output(['objdump','-r','-j','.text.tier','tier.o'],cwd=tmp,text=True)
    print(lines.strip())
    rows=[l.split() for l in lines.splitlines() if 'R_X86_64' in l]
    assert [int(r[0],16) for r in rows]==offsets
    assert [r[1].split('_')[-1] for r in rows]==['GOTPCREL']*2+['PC32']*4+['GOTPCREL']
    table=rows[2][2].split('+')[0]
    assert [r[2] for r in rows[:5]]==['special-0x0000000000000004','resolve-0x0000000000000004',
        table+'+0x000000000000001c',table+'+0x000000000000000c',table+'-0x0000000000000004']
    assert rows[5][2].startswith('.data.rel.ro.') and 'unwrap_failed' in rows[6][2]
    assert all(r[2].endswith('-0x0000000000000004') for r in rows[5:])
    assert elf.section(obj,table)==elf.read(0x7bbf40,48)
    loc=elf.section(obj,rows[5][2].split('-')[0])
    print('location source and target',loc.hex(),elf.read(slots[5],24).hex())
    target=elf.read(va,545)
    def place(blob,refs):
        result=bytearray(blob)
        for i,d in zip(offsets,refs,strict=True):
            if result[i:i+4]!=bytes(4):
                return None
            struct.pack_into('<i',result,i,d-va-i-4)
        return result
    assert place(raw,slots)==target
    for i in range(len(raw)):
        bad=bytearray(raw)
        bad[i]^=1
        assert place(bad,slots)!=target
    for i in range(7):
        bad=slots.copy()
        bad[i]+=1
        assert place(raw,bad)!=target
    diff=[i for i in range(545) if raw[i]!=target[i]]
    print('raw',545-len(diff),'placed 545/545; rejected 545 byte mutations and 7 bad destinations')
    record=dict(label='Perpetual first-tier notional cap',component='assets',dependency=None,
                target_sha256=elf.sha(elf.target),va=hex(va),size=545,source='tier.hex',offset=0,
                source_sha256=elf.sha(raw),rust_sha256=elf.sha((here/'tier.rs').read_bytes()),
                target_body_sha256=elf.sha(target),raw_equal=545-len(diff),raw_differences=diff,
                relocations=[[i,hex(d)] for i,d in zip(offsets,slots)],placed_equal=545)
    for name,value in [('tier.hex',raw.hex()+'\n'),('placements.json',json.dumps([record],indent=2)+'\n')]:
        if '--record' in sys.argv:
            (here/name).write_text(value)
        assert (here/name).read_text()==value

def fixtures():
    start=0x421a520
    trace(start,0x421a67b,[])
    ops=[i.address+i.size+struct.unpack('<i',i.bytes[-4:])[0]
         for i in md.disasm(elf.read(start,347),start) if i.mnemonic=='pcmpeqb']
    assert len(ops)==16
    addresses=[]
    for tail,head in zip(ops[::2],ops[1::2]):
        assert elf.read(tail+4,12)==bytes(12)
        addresses.append(elf.read(head,16)+elf.read(tail,4))
    assert len(set(addresses))==8
    table=list(struct.iter_unpack('<QQ',elf.read(0x7bbf40,48)))
    default=struct.unpack('<Q',elf.read(0x3d19a07,8))[0]
    print('table',table,'default',default)
    def case(owner,kind,value,factor,lots,delta):
        key=0 if kind<2 else value
        base=next((cap for t,cap in table if key>=t),default)
        plain=min(top,base*factor)
        cap=min(top,plain*(3 if owner in addresses else 1))
        worst,px=(top,1) if delta==3 else (1,max(0,min(top,cap//lots+delta)))
        result='0 6d' if worst*lots>top//10 else '2 1a2'
        if result=='2 1a2' and px*lots>min(cap,2**63-2):
            result='2 6c '+struct.pack('>d',cap/1e6).hex()
        return f'{owner.hex()} {kind} {value} {factor} {px} {worst} {lots}\n',f'{plain} {cap} {result}'
    for k in range(5):
        for v in range(256):
            for owner in (addresses[v%8],bytes(20)):
                for factor in (0,1,10,top):
                    for delta in (-1,0,1,3):
                        yield case(owner,k,v,factor,1,delta)
    for a in addresses:
        for i in range(160):
            changed=bytearray(a)
            changed[i//8]^=1<<(i%8)
            yield case(bytes(changed),2,25,1,1,1)
        for threshold,base in table+[(0,default)]:
            for f in range(top//(3*base)-1,top//(3*base)+2):
                yield case(a,3,threshold,f,2,1)


if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir='work') as td:
        exe=compile_pair(Path(td))
        cases=list(fixtures())
        data=''.join(r for r,_ in cases)
        out=sp.check_output([exe],input=data,text=True)
        for (row,want),got in zip(cases,out.splitlines(),strict=True):
            assert want==got,(row,want,got)
        print('cases',len(cases),'input/output',elf.sha(data.encode()),elf.sha(out.encode()))
