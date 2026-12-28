#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target inspection and source-only tests. No captured code execution/emulation."""
import hashlib, io, itertools, json, pathlib, shutil, subprocess, sys
sys.dont_write_bytecode=True
P=pathlib.Path(__file__).resolve().parent
R=P.parents[2]
S=P/'scratch'; S.mkdir(exist_ok=True)
sys.path.insert(0,str(R/'tools'))
from fde_extents import fde_extents
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START=0x4e253d0; END=0x4e255e0

def sha(b): return hashlib.sha256(b).hexdigest()
def require(x,m):
    if not x: raise AssertionError(m)
def run(args,**kw): return subprocess.run(args,check=True,text=True,capture_output=True,**kw).stdout

def inspect(data):
    elf=ELFFile(io.BytesIO(data))
    def read(va,n):
        for s in elf.iter_segments():
            if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz']:
                o=s['p_offset']+va-s['p_vaddr']; return data[o:o+n]
        raise AssertionError(hex(va))
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    body=read(START,END-START)
    ins=list(md.disasm(body,START))
    require(sum(i.size for i in ins)==len(body),'complete decode')
    # Actual FDE plus complete decode/terminators; no seed boundary inference.
    _,fdes,_=fde_extents(data)
    f=next(x for x in fdes if x['start']==START)
    require(f['end']==END,'FDE extent')
    # Decode the actual call-site table, including the distinct completed-value
    # landing pad. This parser accepts only this observed LSDA encoding.
    raw=read(f['lsda'],64)
    require(raw[:2]==bytes.fromhex('ff9b'),'LSDA encodings')
    def uleb(pos):
        value=shift=0
        while True:
            require(pos<len(raw) and shift<64,'bounded ULEB')
            b=raw[pos];pos+=1;value|=(b&127)<<shift
            if b<128:return value,pos
            shift+=7
    delta,pos=uleb(2);type_end=pos+delta
    require(raw[pos]==1,'ULEB call sites');size,pos=uleb(pos+1);table_end=pos+size
    sites=[]
    while pos<table_end:
        row=[]
        for _ in range(4):v,pos=uleb(pos);row.append(v)
        sites.append(row)
    require(pos==table_end and type_end<=len(raw),'LSDA table end')
    for site,landing in [(0x4e2543b,0x4e255c5),(0x4e254a5,0x4e255c5),
                         (0x4e25521,0x4e255c5),(0x4e25597,0x4e255b6)]:
        row=next(r for r in sites if r[0]<=site-START<r[0]+r[1])
        require(START+row[2]==landing and row[3]==0,'cleanup-only call site')
    edges=[(0x595b0e7,0x50d9c50),(0x50d9f55,0x57c3920),
           (0x57c3950,0x4d51ec0),(0x4d51f3f,START),
           (0x4e254a5,0x4d517e0),(0x4e25521,0x57d3a40),
           (0x4e255ac,0x4e4db80),(0x4e25450,0x59d1c50)]
    for site,dest in edges:
        b=read(site,5); require(b[0]==0xe8 and site+5+int.from_bytes(b[1:],'little',signed=True)==dest,'call edge')
    rels={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    require(rels[0x64e7468]['r_addend']==0x595aff0 and rels[0x64e7468]['r_info_type']==8,'startup gate relocation')
    windows=[]
    for a,b in [(START,END),(0x57c3920,0x57c39d4),(0x4d51ed1,0x4d51f44),
                (0x2af07aa,0x2af07da),(0x595b0d4,0x595b0ec),(0x50d9f48,0x50d9f6a)]:
        raw=read(a,b-a); decoded=list(md.disasm(raw,a))
        require(sum(i.size for i in decoded)==len(raw),'window decode')
        windows.append({'start':hex(a),'end':hex(b),'sha256':sha(raw),
            'instructions':[{'va':hex(i.address),'hex':i.bytes.hex(),'text':i.mnemonic+' '+i.op_str} for i in decoded]})
    # Exact predicates checked as part of pinned full body below. They drive the
    # finite boundary decision table, rather than executing x86 instructions.
    at={i.address:i for i in ins}
    for va,text in {0x4e25426:'cmp rax, r12',0x4e254aa:'cmp rax, 1',
                    0x4e254b5:'cmp rax, -1',0x4e254bf:'cmp r14, 1',
                    0x4e25533:'cmp r15, 7',0x4e2557c:'cmp r14, 2'}.items():
        i=at[va];require(i.mnemonic+' '+i.op_str==text,f'predicate {va:x}')
    return {'target_sha256':DIGEST,'fde':f,'lsda':{'va':hex(f['lsda']),'raw':raw[:type_end].hex(),'sites':sites},'windows':windows,
            'direct_edges':[[hex(a),hex(b)] for a,b in edges],
            'inputs':{p:sha((R/p).read_bytes()) for p in ['tools/fde_extents.py','tools/elf_index.py']}},body

def expected(x):
    n,a,b,nt,p,ct=x; ev=[]; consumed=0; out=None
    def fail(v): return [7,v]
    def length(v): ev.append(f'length:{v}');return fail(0x1000+v)
    # Decision rows from 4e2540b..4e254b9, then 4e254bf..4e25537.
    if n==0: out=length(0)
    else:
        consumed=1
        if a==0x8000000000000005: out=length(0)
        else:
            ev.append('number')
            if nt==1: out=fail(p)
            elif nt==(1<<64)-1: out=length(0)
            elif n==1: out=length(1)
            else:
                consumed=2
                if b==0x8000000000000005: out=length(1)
                else:
                    ev.append('content')
                    if ct==7: out=fail(0xabc)
                    elif n!=2:
                        out=length(n);ev.append('drop-content')
                    else: out=[ct,0xabc]+list(range(102,122))+[p]
    ev.append(f'drop-rest:{consumed}:{n}')
    return ','.join(map(str,out))+'|'+','.join(ev)

def main():
    data=(R/'artifacts/node/115/hl-node').read_bytes()
    require(sha(data)==DIGEST,'artifact digest')
    record,body=inspect(data)
    if '--record' in sys.argv: (P/'evidence.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
    require(record==json.loads((P/'evidence.json').read_text(encoding="utf-8")),'frozen target records')
    rejects=0
    for i in range(len(body)):
        changed=bytearray(body);changed[i]^=1
        require(sha(changed)!=record['windows'][0]['sha256'],'body corruption accepted');rejects+=1
    rust=['rustc','+1.95.0','--edition=2024','-C','opt-level=2']
    version=run(['rustc','+1.95.0','--version']).strip()
    run(rust+['--test',str(P/'sequence.rs'),'-o',str(S/'tests')])
    tests=run([str(S/'tests')]);(S/'tests.log').write_text(tests, encoding="utf-8")
    print(tests,end='')
    run(rust+[str(P/'compare.rs'),'-o',str(S/'compare')])
    cases=list(itertools.product([0,1,2,3,8],[0,0x8000000000000005],
                [0,0x8000000000000005],[0,1,(1<<64)-1],
                [0,1,1<<32,1<<63,(1<<64)-1],[2,5,7]))
    source=''.join(' '.join(map(str,c))+'\n' for c in cases)
    actual=run([str(S/'compare')],input=source).splitlines()
    require(len(actual)==len(cases),'case count')
    rows=['input\texpected\tactual']
    for c,a in zip(cases,actual):
        values,events=a.split('|')
        # Error variants initialize only tag/payload in the target. Other output
        # words are deliberately excluded, never asserted zero or native-owned.
        if values.split(',')[0]=='7': values=','.join(values.split(',')[:2])
        a=values+'|'+events; e=expected(c)
        require(a==e,f'boundary mismatch {c}: {a} != {e}')
        rows.append(' '.join(map(str,c))+'\t'+e+'\t'+a)
    (S/'comparison.tsv').write_text('\n'.join(rows)+'\n', encoding="utf-8")
    mutations=[('absent','0000_0000_0005','0000_0000_0004'),
        ('number_error','if tag==1','if tag==2'),('number_none','if tag==u64::MAX','if tag==u64::MAX-1'),
        ('content_error','if value[0]==7','if value[0]==6'),('index','out[22]=index','out[22]=index as u32 as u64'),
        ('length','input.len()!=2','input.len()!=3'),('release_success','owned.value=None','owned.value=Some(value)'),
        ('no_content_drop','self.h.drop_content(v);','let _=v;'),
        ('no_iterator_drop','self.h.drop_remaining(self.consumed, self.total);','let _=self.total;')]
    source_rs=(P/'sequence.rs').read_text(encoding="utf-8"); mutation_logs=[]
    for name,old,new in mutations:
        require(old in source_rs,'mutation applies')
        d=S/name;d.mkdir(exist_ok=True);(d/'sequence.rs').write_text(source_rs.replace(old,new,1), encoding="utf-8")
        run(rust+['--test',str(d/'sequence.rs'),'-o',str(d/'tests')])
        r=subprocess.run([str(d/'tests')],text=True,capture_output=True)
        require(r.returncode!=0,'source mutant survived: '+name)
        mutation_logs.append(name+'\n'+r.stdout+r.stderr)
    (S/'mutations.log').write_text('\n'.join(mutation_logs), encoding="utf-8")
    print(json.dumps({'rust':version,'target_body_bytes':len(body),'boundary_cases':len(cases),
        'byte_corruptions_rejected':rejects,'source_mutants_rejected':len(mutations),
        'target_executed':False,'target_emulated':False,'compiled_byte_identity':False},sort_keys=True))
if __name__=='__main__':main()
