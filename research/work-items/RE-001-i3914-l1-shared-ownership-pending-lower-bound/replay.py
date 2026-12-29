#!/usr/bin/env python3
"""Static target inspection and offline licensed-source builds. No target execution."""
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import capstone
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
UTILITY=ROOT/'research/work-items/RE-010-node115-agent-prune-retain/verify.py'
spec=importlib.util.spec_from_file_location('prior_elf_reader',UTILITY)
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
START,END=0x35c0cf0,0x35c0f14
CALLER=0x3d96e50
SITES=(0x3d96f32,0x3d970fb)
FIELDS={36:2,153:9,310:9,467:2}
TABLE_OFFSETS=[0x31,0xfc,0x1d7,0x1f1]
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def need(ok,msg):
    if not ok: raise AssertionError(msg)
def sha(data):return hashlib.sha256(data).hexdigest()
def destination(body,base,o):return base+o+4+struct.unpack_from('<i',body,o)[0]
def symbol(elf,part):
    vals=[a for a,ns in elf.names.items() if any(part in n for n in ns)]
    need(len(vals)==1,'ambiguous '+part);return vals[0]
def relocs(data,section):
    elf=ELFFile(io.BytesIO(data));sec=elf.get_section_by_name(section);syms=elf.get_section(sec['sh_link'])
    out=[]
    for r in sec.iter_relocations():
        s=syms.get_symbol(r['r_info_sym'])
        out.append(dict(va=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=s.name,symbol_va=s['st_value']))
    return out

def reference(elf,base):
    body=elf.body(base)
    table=destination(body,base,36)
    slots=[destination(body,base,o) for o in (153,310)]
    return dict(base=base,body=body,table=table,table_bytes=elf.read(table,16),slots=slots,
                imports=[elf.got.get(s) for s in slots])

def validate(a,b,rows):
    need(len(a['body'])==len(b['body'])==END-START,'extent')
    need({r['offset']:r['type'] for r in rows}==FIELDS and len(rows)==4,'relocation set')
    masks={o+i for o in FIELDS for i in range(4)}
    need(all(x==y for i,(x,y) in enumerate(zip(a['body'],b['body'])) if i not in masks),'non-relocation bytes')
    for r in (a,b):
        need(destination(r['body'],r['base'],36)==r['table']==destination(r['body'],r['base'],467),'table reference')
        need([destination(r['body'],r['base'],o) for o in (153,310)]==r['slots'],'import reference')
        need(r['imports']==['memcmp','memcmp'] and r['slots'][0]==r['slots'][1],'memcmp binding')
        targets=[r['table']+n-r['base'] for n in struct.unpack('<4i',r['table_bytes'])]
        need(targets==TABLE_OFFSETS,'all four jump-table edges')
    for row in rows:
        need(row['width']==4,'width')
        o=row['offset']
        if row['type']==9:
            need(row['symbol']=='memcmp' and row['addend']==-4,'import relocation')
        else:
            need(row['symbol_va']+row['addend']==b['table']-4,'table relocation')

def validate_table(reference, rows):
    base=reference['table']
    need(len(rows)==4 and {r['va'] for r in rows}=={base+4*i for i in range(4)},'table relocation positions')
    for r in rows:
        offset=r['va']-base
        need(r['type']==2 and r['symbol_va']+r['addend']-r['va']==struct.unpack_from('<i',reference['table_bytes'],offset)[0],'table entry relocation')

def table_controls(reference, rows):
    count=0
    def reject(bad):
        nonlocal count
        try:validate_table(reference,bad)
        except (AssertionError,struct.error):count+=1;return
        raise AssertionError('accepted table relocation corruption')
    for i in range(4):
        for field in ('type','addend','symbol_va','va'):
            bad=copy.deepcopy(rows);bad[i][field]+=1;reject(bad)
    reject(rows[:-1]);reject(rows+[rows[0]])
    bad=copy.deepcopy(rows);bad[1]=copy.deepcopy(bad[0]);reject(bad)
    return count

def controls(a,b,rows):
    count=0
    def reject(x,y,z):
        nonlocal count
        try:validate(x,y,z)
        except (AssertionError,struct.error):count+=1;return
        raise AssertionError('accepted corruption')
    for side in (0,1):
        for field in ('body','table_bytes'):
            for i in range(len((a,b)[side][field])):
                pair=copy.deepcopy([a,b]);data=bytearray(pair[side][field]);data[i]^=1;pair[side][field]=bytes(data)
                reject(*pair,rows)
        for delta in (-1,1):
            pair=copy.deepcopy([a,b]);pair[side]['base']+=delta;reject(*pair,rows)
        pair=copy.deepcopy([a,b]);pair[side]['body']=pair[side]['body'][:-1];reject(*pair,rows)
        pair=copy.deepcopy([a,b]);pair[side]['imports'][0]='bcmp';reject(*pair,rows)
    for i in range(4):
        for field in ('type','width','addend'):
            bad=copy.deepcopy(rows);bad[i][field]+=1;reject(a,b,bad)
    return count

def run(cmd,env,log):
    p=subprocess.run(cmd,cwd=ROOT,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    log.write(p.stdout);log.flush()
    need(p.returncode==0,'command failed: '+str(cmd)+'\n'+p.stdout[-4000:])
    return p.stdout

def main():
    target_data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(target_data)==SHA,'target digest')
    target=v.Elf(target_data,False);need(target.fdes[START]['end']==END,'complete helper FDE')
    need(target.fdes[CALLER]['end']==0x3d97260,'caller FDE')
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ins=list(md.disasm(target.body(START),START));need(sum(i.size for i in ins)==END-START,'complete decode')
    for site in SITES:
        raw=target.read(site,5);need(raw[0]==0xe8 and site+5+struct.unpack_from('<i',raw,1)[0]==START,'direct caller edge')
        need(target.read(site-10,5)==bytes.fromhex('b902000000'),'unbounded caller discriminant')
    work=ROOT/'work/worker39-pending-lower-bound';work.mkdir(parents=True,exist_ok=True)
    env=dict(os.environ,CARGO_BUILD_JOBS='2')
    outputs=[]
    with tempfile.TemporaryDirectory(dir=work) as tmp, (work/'build.log').open('w') as log:
        tmp=Path(tmp);env['CARGO_HOME']=str(tmp/'cargo-home')
        for n in range(2):
            out=tmp/str(n)
            cmd=['cargo','+1.95.0','rustc','--offline','--locked','--release','--jobs','2','--manifest-path',str(HERE/'probe/Cargo.toml'),'--target-dir',str(out),'--','-Clink-arg=-Wl,--emit-relocs']
            run(cmd,env,log);outputs.append(v.Elf((out/'release/agent_prune_probe').read_bytes(),True))
        tests=run(['cargo','+1.95.0','test','--offline','--locked','--release','--jobs','2','--manifest-path',str(HERE/'probe/Cargo.toml'),'--target-dir',str(tmp/'tests'),'--','--test-threads=1'],env,log)
        need('3 passed; 0 failed' in tests,'Rust tests')
    first,second=outputs;need(first.table('.text')==second.table('.text'),'two-build text drift')
    results=[]
    for probe in outputs:
        base=symbol(probe,'lower_bound');a=reference(target,START);b=reference(probe,base)
        rows=[dict(offset=r['va']-base,width=4,**{k:val for k,val in r.items() if k!='va'}) for r in relocs(probe.data,'.rela.text') if base<=r['va']<base+probe.size[base]]
        validate(a,b,rows)
        table_rows=[r for r in relocs(probe.data,'.rela.rodata') if b['table']<=r['va']<b['table']+16]
        validate_table(b,table_rows)
        next_va=symbol(probe,'ExtractIfInner')
        partial=v.compare(probe.body(next_va),target.body(0x39139b0),probe.rows(next_va))
        need(not partial['relocation_qualified'],'timestamp helper remains unmatched')
        results.append(dict(base=base,source_body_sha256=sha(b['body']),source_body_hex=b['body'].hex(),
          text_sha256=sha(probe.table('.text')),relocations=rows,table_va=b['table'],table_hex=b['table_bytes'].hex(),
          table_relocations=table_rows,comparison=v.compare(b['body'],a['body'],rows),
          rejected_controls=controls(a,b,rows)+table_controls(b,table_rows),unmatched_extract_next=dict(source_va=next_va,target_va=0x39139b0,**partial)))
    need(results[0]==results[1],'two-build records drift')
    sources=[HERE/'probe/Cargo.toml',HERE/'probe/Cargo.lock',HERE/'probe/src/main.rs',HERE/'tests.rs',UTILITY]
    sources+=sorted((ROOT/'research/work-items/RE-010-node115-agent-prune-retain/probe/found').rglob('*.rs'))
    sources+=[ROOT/'research/work-items/RE-010-node115-agent-prune-retain/probe/found/Cargo.toml']
    def file_offset(va):
        sec,=[s for s in target.secs if s['type']!=8 and s['address'] and s['address']<=va<s['address']+s['size']]
        return sec['offset']+va-sec['address']
    record=dict(target_sha256=SHA,target_file_offset=file_offset(START),target_table_file_offset=file_offset(a['table']),target_fde=target.fdes[START],target_body_sha256=sha(target.body(START)),
       target_table_va=a['table'],target_table_hex=a['table_bytes'].hex(),table_offsets=TABLE_OFFSETS,
       caller_fde=target.fdes[CALLER],caller_body_sha256=sha(target.body(CALLER)),direct_calls=[hex(s) for s in SITES],
       source_hashes={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in sources},
       rustc=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),builds=2,result=results[0])
    asm='\n'.join(f'{i.address:08x}  {i.bytes.hex():30s}  {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
    for lo,hi in [(0x3d96f15,0x3d96f37),(0x3d970d6,0x3d97100)]:
        asm+=f'\n# caller slice {lo:#x}..{hi:#x}\n'
        asm+='\n'.join(f'{i.address:08x}  {i.bytes.hex():30s}  {i.mnemonic} {i.op_str}'.rstrip() for i in md.disasm(target.read(lo,hi-lo),lo))+'\n'
    encoded=json.dumps(record,indent=2)+'\n'
    # First observation capture is opt-in; ordinary replay never writes tracked files.
    if os.environ.get('CAPTURE_PENDING_LOWER_BOUND')=='1':
        (HERE/'records.json').write_text(encoded, encoding="utf-8");(HERE/'observations.asm').write_text(asm, encoding="utf-8")
    (work/'latest-records.json').write_text(encoded, encoding="utf-8")
    saved=json.loads((HERE/'records.json').read_text(encoding="utf-8"))
    need({k:v for k,v in saved.items() if k!='result'}=={k:v for k,v in record.items() if k!='result'},'target/source contract drift')
    # Linked addresses vary with checkout-path metadata. Validate their actual
    # destinations above, retain raw per-run records, and compare stable metrics.
    for key in ('bytes','relocation_bytes','non_relocation_bytes','equal_non_relocation_bytes','relocation_qualified'):
        need(saved['result']['comparison'][key]==record['result']['comparison'][key],'comparison drift '+key)
    need(saved['result']['rejected_controls']==record['result']['rejected_controls'],'controls drift')
    for key in ('bytes','non_relocation_bytes','equal_non_relocation_bytes','non_relocation_difference_offsets'):
        need(saved['result']['unmatched_extract_next'][key]==record['result']['unmatched_extract_next'][key],'unmatched candidate drift')
    need((HERE/'observations.asm').read_text(encoding="utf-8")==asm,'disassembly drift')
    print(json.dumps(dict(target=SHA,helper=hex(START),bytes=548,non_relocation_equal=532,table_edges=4,
       builds=2,rust_tests=3,rejected_controls=results[0]['rejected_controls'],timestamp_next='unmatched',status='PASS')))
if __name__=='__main__':main()
