#!/usr/bin/env python3
"""Static #115 full-body comparison. Execute only independently compiled Rust checks."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import capstone
from elftools.elf.elffile import ELFFile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/serialization-peer-map-writer'
WORK.mkdir(parents=True, exist_ok=True)
spec = importlib.util.spec_from_file_location('base', ROOT / 'research/work-items/RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py')
base = importlib.util.module_from_spec(spec); spec.loader.exec_module(base)
START, END = 0x5200490, 0x5200806
FLAGS = ['--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
RECORD = sys.argv[1:] == ['--record']
assert not sys.argv[1:] or RECORD

def run(args, cwd=ROOT, env=None):
    r = subprocess.run(list(map(str,args)), cwd=cwd, env=env, text=True, capture_output=True)
    if r.returncode:
        raise RuntimeError(f'{args}: {r.returncode}\n{r.stdout}\n{r.stderr}')
    return r.stdout + r.stderr

def save(name, data):
    if not isinstance(data,str): data=json.dumps(data,indent=2,sort_keys=True)+'\n'
    if RECORD: (HERE/name).write_text(data, encoding="utf-8")
    else: assert (HERE/name).read_text(encoding="utf-8")==data, name+' differs'

def build(model=None):
    with tempfile.TemporaryDirectory(prefix='build-',dir=WORK) as t:
        t=Path(t)
        (t/'model.rs').write_text(model or (HERE/'model.rs').read_text(encoding="utf-8"), encoding="utf-8")
        (t/'probe.rs').write_text((HERE/'probe.rs').read_text(encoding="utf-8"), encoding="utf-8")
        run(['rustc','+1.95.0',*FLAGS,'--crate-type=rlib','--crate-name=size_model','-Cembed-bitcode=yes','-Ccodegen-units=1','-o','libsize_model.rlib','model.rs'],t)
        run(['rustc','+1.95.0',*FLAGS,'--crate-name=peers','-Clto=thin','-Ccodegen-units=7','-Csave-temps','--extern','size_model=libsize_model.rlib','-o','probe','probe.rs'],t)
        found=[]
        objects=[base.Obj(path.read_bytes()) for path in t.glob('*.rcgu.o')]
        for obj in objects:
            if any(name=='vec_map' and kind==2 and sec and size for name,kind,sec,value,size in obj.syms):
                fn=obj.function('^vec_map$'); operands=[]
                for r in fn['relocations']:
                    if r['kind']!=2: continue
                    owners=[(o,s) for o in objects for s in o.syms if s[0]==r['symbol'] and s[2]]
                    assert len(owners)==1
                    owner,(name,kind,sec,value,size)=owners[0]
                    sh=owner.sh[sec]; size=size or sh[5]-value
                    raw=owner.data[sh[4]+value:sh[4]+value+size]
                    item=dict(offset=r['offset'],bytes=raw.hex())
                    if len(raw)==24:
                        rr,=[q for q in owner.rel.get(sec,[]) if q['offset']==value]
                        ns=next(s for s in owner.syms if s[0]==rr['symbol']); ss=owner.sh[ns[2]]
                        off=ss[4]+ns[3]+rr['addend']; n=struct.unpack_from('<Q',raw,8)[0]
                        item['path']=owner.data[off:off+n].decode()
                    operands.append(item)
                found.append((fn,operands))
        assert len(found)==1
        return found[0]

def main():
    data,secs,rows=base.load_target(); ends={r['start']:r['end'] for r in rows}
    assert ends[START]==END
    read=lambda va,n:base.read_va(data,secs,va,n)
    target=read(START,END-START)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins=list(md.disasm(target,START));assert sum(i.size for i in ins)==len(target)
    boundaries={i.address for i in ins}
    branches=[dict(at=hex(i.address),op=i.mnemonic,to=hex(i.operands[0].imm)) for i in ins if i.group(capstone.CS_GRP_JUMP)]
    assert all(int(i['to'],16) in boundaries for i in branches)
    elf=ELFFile(io.BytesIO(data)); rela=elf.get_section_by_name('.rela.dyn')
    relative={r['r_offset']:r['r_addend'] for r in rela.iter_relocations() if r['r_info_type']==8}
    calls=[i for i in ins if i.mnemonic=='call']
    direct=[i for i in calls if i.operands[0].type==capstone.CS_OP_IMM]
    assert [i.operands[0].imm for i in direct]==[0x5822910,0x5821f30,0x5822910,0x5963a10,0x5963a10]
    assert len(calls)==6
    caller_start=0x5aaa810; caller=read(caller_start,ends[caller_start]-caller_start)
    ci=list(md.disasm(caller,caller_start));assert sum(i.size for i in ci)==len(caller)
    incoming=[i for i in ci if i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm==START]
    assert [i.address for i in incoming]==[0x5aaa87a]
    helpers=[]
    for va in [0x5822910,0x5821f30,0x5963a10,0x1680c10]:
        helpers.append(dict(start=hex(va),end=hex(ends[va]),sha256=base.sha(read(va,ends[va]-va))))
    obs=dict(target_sha256=base.SHA256,start=hex(START),end=hex(END),body_sha256=base.sha(target),
             file_offset=next(s['offset']+START-s['address'] for s in secs if s['address']<=START<s['address']+s['size'] and s['type']!=8),
             branches=branches,calls=[dict(at=hex(i.address),bytes=i.bytes.hex(),operand=i.op_str) for i in calls],helpers=helpers,
             caller=dict(start=hex(caller_start),end=hex(ends[caller_start]),sha256=base.sha(caller),incoming=hex(incoming[0].address)))
    save('observations.json',obs)
    save('target.asm',''.join(f'{i.address:08x}  {i.bytes.hex():<30}  {i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins))
    first=build();second=build();assert first==second
    fn,operands=first; body=fn['body']; rel=fn['relocations']
    assert len(body)==len(target) and len(rel)==8
    masks=[dict(offset=r['offset'],type=r['kind'],addend=r['addend'],width=4) for r in rel]
    cmp=base.compare(body,target,masks);assert cmp['relocation_qualified']
    destinations=[0x5822910,0x459e6c,0x5821f30,0x5822910,0x5963a10,0x5963a10,0x64a3718,0x64df830]
    roles=['varint_usize','u32_zero','Word','varint_usize','do_reserve_and_handle','do_reserve_and_handle','btree_location','unwrap_failed']
    bindings=[]
    for r,va,role in zip(rel,destinations,roles):
        assert r['addend']==-4
        actual=START+r['offset']+4+struct.unpack_from('<i',target,r['offset'])[0]
        assert actual==va
        at=START+r['offset']; owner,=[i for i in ins if i.address<=at<i.address+i.size]
        assert r['offset']==owner.address-START+owner.size-4
        if r['kind']==4: assert owner.mnemonic=='call' and role in r['symbol']
        elif r['kind']==2: assert owner.mnemonic=='lea'
        else: assert r['kind']==9 and owner.mnemonic=='call' and role in r['symbol']
        item=dict(**r,target=hex(va),role=role)
        if role=='u32_zero':
            source=next(q for q in operands if q['offset']==r['offset'])
            assert source['bytes']=='00000000' and read(va,4)==bytes(4)
            item['data']='00000000'
        if role=='btree_location':
            source=next(q for q in operands if q['offset']==r['offset'])
            raw=read(va,24); n,line,column=struct.unpack_from('<QII',raw,8)
            path=read(relative[va],n).decode()
            assert bytes.fromhex(source['bytes'])[8:]==raw[8:]
            assert source['path']==path and (line,column)==(534,47)
            assert path.endswith('/library/alloc/src/collections/btree/navigate.rs')
            item.update(path=path,line=line,column=column,path_rela=hex(relative[va]))
        if role=='unwrap_failed':
            assert relative[va]==0x1680c10
            item['rela_addend']=hex(relative[va])
        bindings.append(item)
    maskbytes={i for r in rel for i in range(r['offset'],r['offset']+4)}
    for off in range(len(body)):
        if off not in maskbytes:
            bad=bytearray(body);bad[off]^=1
            assert not base.compare(bytes(bad),target,masks)['relocation_qualified']
    for r,dest in zip(rel,destinations):
        bad=bytearray(target);bad[r['offset']]^=1
        assert START+r['offset']+4+struct.unpack_from('<i',bad,r['offset'])[0]!=dest
    source=(HERE/'model.rs').read_text(encoding="utf-8")
    old=source.replace('        let start = self.inner.len();\n        if !bytes.is_empty() {','        if !bytes.is_empty() {\n            let start = self.inner.len();').replace('        unsafe { self.inner.set_len','        let start = self.inner.len();\n        unsafe { self.inner.set_len')
    assert old!=source
    baseline,_=build(old);assert len(baseline['body'])==902
    save('baseline.json',dict(bytes=len(baseline['body']),target_bytes=len(target),source_sha256=base.sha(baseline['body']),result='extent mismatch',change='read length after copying rather than preserve pre-copy offset'))
    save('compiled.hex',body.hex()+'\n')
    save('comparison.json',dict(comparison=cmp,source_sha256=base.sha(body),target_sha256=base.sha(target),relocations=bindings,
         source_operands=operands,two_builds_equal=True,corruption_controls=dict(nonrelocation_bytes=len(body)-len(maskbytes),relocation_destinations=8),
         flags=FLAGS+['-Clto=thin','-Ccodegen-units=7'],placement='unmodified unlinked compiler section; no byte patching'))
    print(f'PASS complete FDE: {len(body)} bytes; {cmp["equal_non_relocation_bytes"]} unmasked bytes equal; 8 checked references; 862 corruption controls')
    print('PASS previous reload-after-copy model rejected: 902 bytes versus 886')
    # Capacity/append controls execute only this packet\'s independently authored writer.
    with tempfile.TemporaryDirectory(prefix='checks-',dir=WORK) as t:
        t=Path(t); (t/'model.rs').write_text(source, encoding="utf-8"); (t/'checks.rs').write_text((HERE/'checks.rs').read_text(encoding="utf-8"), encoding="utf-8")
        for opt in ('0','3'):
            run(['rustc','+1.95.0','--edition=2021','-Copt-level='+opt,'-Coverflow-checks=yes','--crate-type=rlib','--crate-name=size_model','model.rs','-o','libsize_model.rlib'],t)
            run(['rustc','+1.95.0','--edition=2021','-Copt-level='+opt,'-Coverflow-checks=yes','--extern','size_model=libsize_model.rlib','checks.rs','-o','checks'],t)
            print('opt='+opt+': '+run([t/'checks'],t).strip())
        mutations=[('discard prefix','let start = self.inner.len();','self.inner.clear(); let start = self.inner.len();'),
                   ('retain old length','self.inner.set_len(start + bytes.len())','self.inner.set_len(start)')]
        for name,old,new in mutations:
            assert old in source
            (t/'model.rs').write_text(source.replace(old,new), encoding="utf-8")
            run(['rustc','+1.95.0','--edition=2021','-Copt-level=3','--crate-type=rlib','--crate-name=size_model','model.rs','-o','libsize_model.rlib'],t)
            run(['rustc','+1.95.0','--edition=2021','-Copt-level=3','--extern','size_model=libsize_model.rlib','checks.rs','-o','checks'],t)
            result=subprocess.run([t/'checks'],cwd=t,capture_output=True,text=True)
            assert result.returncode!=0 and 'panicked' in result.stderr,name
            print('PASS writer mutation rejected: '+name)
    save('tools.json',dict(rustc=run(['rustc','+1.95.0','--version']).strip(),capstone=capstone.__version__,objdump=run(['objdump','--version']).splitlines()[0]))
    print('PASS static target inspection only; helper body equivalence and whole-node identity remain open')

if __name__=='__main__': main()
