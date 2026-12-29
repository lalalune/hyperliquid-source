#!/usr/bin/env python3
"""Static #115 comparison and authored Rust checks; no target execution.
No arguments: compare committed observations; --record: record new packet outputs.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/round8-state-option'
WORK.mkdir(parents=True, exist_ok=True)
spec = importlib.util.spec_from_file_location('base', ROOT / 'research/work-items/RE-005-node115-serialization-newtype-u8x32-decode/rebuild.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
START, END = 0x4e09fe0, 0x4e0a1f6
DESTS = [0x5822910, 0x5822910, 0x542c880, 0x5b56bf0, 0x542d2c0,
         0x5200b30, 0x5826990, 0x582bf00, 0x5963a10, 0x5963a10]
SYMBOLS = ['varint_usize', 'varint_usize', 'Elem32', 'Vec64', 'AddrSetRaw',
           'enc_large', 'enc_small', 'Tail', 'do_reserve_and_handle', 'do_reserve_and_handle']
FLAGS = ['--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes']
RECORD = sys.argv[1:] == ['--record']
assert not sys.argv[1:] or RECORD

def run(args, cwd=ROOT, env=None):
    r = subprocess.run(list(map(str,args)),cwd=cwd,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if r.returncode:
        print(r.stdout)
        raise RuntimeError(f'command failed ({r.returncode}): {args}')
    return r.stdout

def keep(name, content):
    p = HERE / name
    if RECORD: p.write_text(content, encoding="utf-8")
    else: assert p.read_text(encoding="utf-8") == content, f'{name} differs'

def dump(obj): return json.dumps(obj,indent=2,sort_keys=True)+'\n'

def build(directory):
    run(['rustc','+1.95.0',*FLAGS,'--crate-type=rlib','--crate-name=size_model',
         '-Cembed-bitcode=yes','-Ccodegen-units=1','-o','libsize_model.rlib',HERE/'model.rs'], directory)
    run(['rustc','+1.95.0',*FLAGS,'--crate-name=state_record','-Clto=thin','-Ccodegen-units=4',
         '-Csave-temps','--extern','size_model=libsize_model.rlib','-o','probe',HERE/'probe.rs'],directory)
    found=[]
    for p in directory.glob('*.rcgu.o'):
        o=base.Obj(p.read_bytes())
        for name,kind,sec,value,size in o.syms:
            if kind==2 and sec and size and 'StateRecord' in name and 'encode' in name:
                section=o.sh[sec]
                assert value==0 and size==section[5]
                found.append(dict(symbol=name,body=o.data[section[4]:section[4]+size],relocations=o.rel.get(sec,[])))
    assert len(found)==1
    return found[0]

def main():
    data,secs,rows=base.load_target()
    ends={r['start']:r['end'] for r in rows}
    assert ends[START]==END
    target=base.read_va(data,secs,START,END-START)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins=list(md.disasm(target,START));assert sum(i.size for i in ins)==len(target)
    calls=[i for i in ins if i.mnemonic=='call']
    assert [i.operands[0].imm for i in calls]==DESTS
    starts={i.address for i in ins}
    branches=[dict(at=hex(i.address),op=i.mnemonic,to=hex(i.operands[0].imm)) for i in ins if i.group(capstone.CS_GRP_JUMP)]
    assert all(int(b['to'],16) in starts for b in branches)
    caller_start=0x542cc40;caller_end=ends[caller_start]
    caller=base.read_va(data,secs,caller_start,caller_end-caller_start)
    ci=list(md.disasm(caller,caller_start));assert sum(i.size for i in ci)==len(caller)
    incoming=[dict(at=hex(i.address),bytes=i.bytes.hex(),target=hex(START)) for i in ci if i.mnemonic=='call' and i.operands[0].type==capstone.CS_OP_IMM and i.operands[0].imm==START]
    assert len(incoming)==1
    helper=[]
    for dest in sorted(set(DESTS)):
        assert dest in ends
        helper.append(dict(start=hex(dest),end=hex(ends[dest]),sha256=base.sha(base.read_va(data,secs,dest,ends[dest]-dest))))
    obs=dict(target_sha256=base.SHA256,start=hex(START),end=hex(END),sha256=base.sha(target),
             fde_bytes=END-START,branches=branches,calls=[dict(at=hex(i.address),bytes=i.bytes.hex(),to=hex(i.operands[0].imm)) for i in calls],
             helpers=helper,caller=dict(start=hex(caller_start),end=hex(caller_end),sha256=base.sha(caller),incoming=incoming))
    keep('observations.json',dump(obs))
    keep('target.asm',''.join(f'{i.address:08x}  {i.bytes.hex():<30}  {i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in ins))
    with tempfile.TemporaryDirectory(prefix='a-',dir=WORK) as a, tempfile.TemporaryDirectory(prefix='b-',dir=WORK) as b:
        first=build(Path(a));second=build(Path(b));assert first==second
    body=first['body'];rel=first['relocations'];assert len(body)==len(target) and len(rel)==10
    masks=[dict(offset=r['offset'],type=r['kind'],addend=r['addend'],width=4) for r in rel]
    comparison=base.compare(body,target,masks);assert comparison['relocation_qualified']
    bindings=[]
    for r,call,dest,label in zip(rel,calls,DESTS,SYMBOLS):
        assert r['kind']==4 and r['addend']==-4 and label in r['symbol']
        assert r['offset']==call.address-START+1
        actual=START+r['offset']+4+struct.unpack_from('<i',target,r['offset'])[0]
        assert actual==dest
        bindings.append(dict(**r,target=hex(dest),role=label))
    # Reject corruption outside masks, and independently check masked call destinations.
    masked_bytes={i for r in rel for i in range(r['offset'],r['offset']+4)}
    controls=0
    for at in range(len(body)):
        if at in masked_bytes: continue
        bad=bytearray(body);bad[at]^=1
        assert not base.compare(bytes(bad),target,masks)['relocation_qualified'];controls+=1
    for r,dest in zip(rel,DESTS):
        bad=bytearray(target);bad[r['offset']]^=1
        assert START+r['offset']+4+struct.unpack_from('<i',bad,r['offset'])[0]!=dest
    keep('compiled.hex',body.hex()+'\n')
    report=dict(comparison=comparison,source_sha256=base.sha(body),target_sha256=base.sha(target),
                two_builds_equal=True,relocations=bindings,negative_nonrelocation_bytes=controls,negative_call_bindings=10,
                flags=FLAGS+['-Clto=thin','-Ccodegen-units=4'],placement='unlinked; no operands patched')
    keep('comparison.json',dump(report))
    print(f'complete FDE: {len(body)} bytes; {comparison["equal_non_relocation_bytes"]} non-relocation bytes equal; 10 call bindings; {controls+10} corruptions rejected')
    env=os.environ.copy();env['CARGO_BUILD_JOBS']='2';env['CARGO_TARGET_DIR']=str(WORK/'cargo')
    crate=ROOT/'src/bincode-fork/Cargo.toml'
    source=ROOT/'src/bincode-fork/src/state_record.rs'
    for profile in ('debug','release'):
        opts=[] if profile=='debug' else ['--release']
        print(run(['cargo','+1.95.0','build','--offline','--locked','--jobs','2','--manifest-path',crate,*opts],env=env).strip())
        dep=WORK/'cargo'/profile
        wrapper=WORK/f'check-{profile}.rs'
        wrapper.write_text('pub use bincode_fork::{Encode,EncodeError,EncoderImpl,Writer};\n'+f'#[path={json.dumps(str(source))}] mod recovered;\n'+f'include!({json.dumps(str(HERE/"checks.rs"))});\n', encoding="utf-8")
        flags=[] if profile=='debug' else ['-Copt-level=3','-Cpanic=abort']
        cmd=['rustc','+1.95.0','--edition=2021','--crate-name=checks',*flags,'--extern',f'bincode_fork={dep}/libbincode_fork.rlib','-L',f'dependency={dep}/deps']
        exe=WORK/f'checks-{profile}'
        run([*cmd,wrapper,'-o',exe]);print(profile+': '+run([exe]).strip())
        if profile=='debug':
            original=source.read_text(encoding="utf-8")
            mutations=[('wrong scalar','e.write_u64(self.scalar_at90)?;','e.write_u64(0)?;'),
                       ('missing count','e.write_usize(self.rows.len())?;',''),
                       ('wrong presence','None => e.write_u8(0)?','None => e.write_u8(1)?'),
                       ('extra variant tag','PresentPayload::At30(value) => value.encode(e)?,','PresentPayload::At30(value) => { e.write_u8(1)?; value.encode(e)?; },'),
                       ('ignored leaf error','self.field_at18.encode(e)?;','let _ = self.field_at18.encode(e);')]
            for j,(name,old,new) in enumerate(mutations):
                assert old in original
                mutant=WORK/f'mutant{j}.rs';mutant.write_text(original.replace(old,new), encoding="utf-8")
                wrapper.write_text('pub use bincode_fork::{Encode,EncodeError,EncoderImpl,Writer};\n'+f'#[path={json.dumps(str(mutant))}] mod recovered;\n'+f'include!({json.dumps(str(HERE/"checks.rs"))});\n', encoding="utf-8")
                run([*cmd,wrapper,'-o',exe]);r=subprocess.run([exe],capture_output=True,text=True)
                assert r.returncode!=0 and 'panicked' in r.stderr,name
                print('production mutation rejected: '+name)
    versions={k:run(v).strip() for k,v in {'rustc':['rustc','+1.95.0','--version'],'objdump':['objdump','--version']}.items()}
    versions['capstone']=capstone.__version__
    keep('tools.json',dump(versions))
    print('PASS: target only parsed; authored Rust checks executed; no gate change')

if __name__=='__main__': main()
