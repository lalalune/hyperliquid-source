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
WORK = ROOT / 'work/serialization-peer-map-scalars'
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

GENERATED_SCALARS = {}

def build(model=None):
    GENERATED_SCALARS.clear()
    with tempfile.TemporaryDirectory(prefix='build-',dir=WORK) as t:
        t=Path(t)
        (t/'model.rs').write_text(model or (HERE/'model.rs').read_text(encoding="utf-8"), encoding="utf-8")
        (t/'probe.rs').write_text((HERE/'probe.rs').read_text(encoding="utf-8"), encoding="utf-8")
        run(['rustc','+1.95.0',*FLAGS,'--crate-type=rlib','--crate-name=size_model','-Cembed-bitcode=yes','-Ccodegen-units=1','-o','libsize_model.rlib','model.rs'],t)
        run(['rustc','+1.95.0',*FLAGS,'--crate-name=peers','-Clto=thin','-Ccodegen-units=7','-Csave-temps','--extern','size_model=libsize_model.rlib','-o','probe','probe.rs'],t)
        found=[]
        objects=[base.Obj(path.read_bytes()) for path in t.glob('*.rcgu.o')]
        for obj in objects:
            for name,kind,sec,value,size in obj.syms:
                if kind==2 and sec and size and ('Word' in name or 'varint_usize' in name):
                    f=obj.function('^'+name+'$')
                    GENERATED_SCALARS[str(size)+'-'+('Word' if 'Word' in name else 'usize')+'.json']=dict(symbol=name,body=f['body'].hex(),relocations=f['relocations'])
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
    # Replay the unchanged former packet through its original root-relative context.
    import types
    old=types.ModuleType('former'); old.__file__=str(HERE/'replay.py')
    exec(compile((HERE/'former/replay.py').read_text(encoding="utf-8"),str(HERE/'former/replay.py'),'exec'),old.__dict__)
    old.HERE=HERE/'former';old.ROOT=ROOT;old.WORK=WORK;old.RECORD=False
    old.main()
    data,secs,rows=base.load_target(); ends={r['start']:r['end'] for r in rows}
    read=lambda va,n:base.read_va(data,secs,va,n)
    assert ends[START]==END
    first=build();scalar_first=dict(GENERATED_SCALARS);second=build();assert first==second and scalar_first==GENERATED_SCALARS
    fn,operands=first;body=fn['body'];rel=fn['relocations'];target=read(START,END-START)
    assert len(body)==868 and len(target)==886 and len(rel)==8
    # Keep whole extents: unequal lengths must never be padded/truncated for credit.
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins=list(md.disasm(body,0));assert sum(i.size for i in ins)==len(body)
    source_boundaries={i.address for i in ins}
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP): assert i.operands[0].imm in source_boundaries
    target_ins=list(md.disasm(target,START))
    calls=[dict(at=hex(i.address),bytes=i.bytes.hex(),operand=i.op_str) for i in target_ins if i.mnemonic=='call']
    record=dict(source_bytes=len(body),target_bytes=len(target),source_sha256=base.sha(body),target_sha256=base.sha(target),
        target_artifact_sha256=base.SHA256,source_relocations=rel,target_calls=calls,two_builds_equal=True,
        result='extent mismatch; no aligned byte credit or relocation placement',source_operands=operands)
    save('integrated-comparison.json',record);save('integrated.hex',body.hex()+'\n')
    save('integrated.asm',''.join(f'{i.address:04x}  {i.bytes.hex():<30}  {i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins))
    print('PASS preserved negative result: real-codec caller 868 bytes versus target 886; all eight source relocations retained')
    # Report actual scalar bodies too, without mistaking ABI-compatible callees for byte identity.
    scalar=[]
    for kind,needle,va in [('Word','367-Word.json',0x5821f30),('usize','568-usize.json',0x5822910)]:
        f=GENERATED_SCALARS[needle];b=bytes.fromhex(f['body']);t=read(va,ends[va]-va)
        scalar.append(dict(role=kind,source=f,target_start=hex(va),target_end=hex(ends[va]),target_sha256=base.sha(t),source_bytes=len(b),target_bytes=len(t),result='extent mismatch'))
    save('scalar-comparisons.json',scalar)
    with tempfile.TemporaryDirectory(prefix='codec-',dir=WORK) as t:
        t=Path(t)
        for name in ['model.rs','probe.rs','codec_checks.rs']:(t/name).write_bytes((HERE/name).read_bytes())
        for opt in ['0','3']:
            run(['rustc','+1.95.0','--edition=2021','-Awarnings','-Copt-level='+opt,'-Coverflow-checks=yes','--crate-type=rlib','--crate-name=size_model','model.rs','-o','libsize_model.rlib'],t)
            run(['rustc','+1.95.0','--edition=2021','-Awarnings','-Copt-level='+opt,'-Coverflow-checks=yes','--extern','size_model=libsize_model.rlib','codec_checks.rs','-o','checks'],t)
            print('integrated opt='+opt+': '+run([t/'checks'],t).strip())
        original=(HERE/'probe.rs').read_text(encoding="utf-8")
        for name,before,after in [('wrong scalar marker','w.write(&[251])?','w.write(&[252])?'),('wrong key tag','Word(0).encode(e)?','Word(1).encode(e)?'),('omit flag','(self.flag as u8).encode(e)?','(false as u8).encode(e)?'),('wrong map count','length(e, x.len())?','length(e, x.len()+1)?')]:
            assert before in original
            (t/'probe.rs').write_text(original.replace(before,after), encoding="utf-8")
            run(['rustc','+1.95.0','--edition=2021','-Awarnings','-Copt-level=3','--extern','size_model=libsize_model.rlib','codec_checks.rs','-o','checks'],t)
            r=subprocess.run([t/'checks'],cwd=t,capture_output=True,text=True)
            assert r.returncode!=0 and 'panicked' in r.stderr,name
            print('PASS integrated mutation rejected: '+name)
    print('PASS static target reads and independently authored Rust only; no target execution')

if __name__=='__main__': main()
