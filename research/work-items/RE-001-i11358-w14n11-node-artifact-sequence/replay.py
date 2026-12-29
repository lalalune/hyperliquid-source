#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static inspection and authored Rust only. Never execute/emulate the artifact."""
import gzip, hashlib, io, itertools, json, pathlib, struct, subprocess, sys
sys.dont_write_bytecode=True
P=pathlib.Path(__file__).resolve().parent
R=P.parents[2]
S=P/'scratch';S.mkdir(exist_ok=True)
sys.path.insert(0,str(R/'tools'))
from fde_extents import fde_extents
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x4e249e0,0x4e24dd4
MIN=1<<63; ABSENT=MIN+5; MASK=(1<<64)-1; FILL=0x5a5a5a5a5a5a5a5a

def sha(b):return hashlib.sha256(b).hexdigest()
def require(ok,msg):
    if not ok:raise AssertionError(msg)
def run(a,**kw):return subprocess.run(a,check=True,text=True,capture_output=True,**kw).stdout

def inspect(data):
    require(sha(data)==DIGEST,'artifact digest')
    elf=ELFFile(io.BytesIO(data))
    def read(va,n):
        for s in elf.iter_segments():
            if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz']:
                off=s['p_offset']+va-s['p_vaddr'];return data[off:off+n]
        raise AssertionError(f'unmapped {va:x}')
    _,fdes,_=fde_extents(data)
    f=next(x for x in fdes if x['start']==START)
    require(f['end']==END,'complete FDE')
    raw=read(f['lsda'],128)
    require(raw[:2]==bytes.fromhex('ff9b'),'LSDA encodings')
    def uleb(p):
        v=shift=0
        while True:
            require(p<len(raw) and shift<64,'ULEB bound');b=raw[p];p+=1;v|=(b&127)<<shift
            if b<128:return v,p
            shift+=7
    d,pos=uleb(2);type_end=pos+d
    require(raw[pos]==1,'call site encoding');size,pos=uleb(pos+1);end=pos+size
    sites=[]
    while pos<end:
        row=[]
        for _ in range(4):v,pos=uleb(pos);row.append(v)
        sites.append(row)
    require(pos==end and type_end<=len(raw),'LSDA bounds')
    lsda={'va':hex(f['lsda']),'hex':raw[:type_end].hex(),'sites':sites}
    for call,landing in [(0x4e24a4a,0x4e24db9),(0x4e24ab8,0x4e24db9),
                         (0x4e24b2c,0x4e24da1),(0x4e24c95,0x4e24da1),
                         (0x4e24d36,0x4e24d7d),(0x4e24d66,0x4e24d8c)]:
        row=next(r for r in sites if r[0]<=call-START<r[0]+r[1])
        require(START+row[2]==landing and row[3]==0,'cleanup-only landing')
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    windows=[]
    ranges=[(START,END),(0x4e4db50,0x4e4db7b),(0x4e52310,0x4e5233c),
            (0x4d518c0,0x4d519b5),(0x57c3fbb,0x57c3fe1),
            (0x2af07aa,0x2af07da),(0x57c39a5,0x57c39ab)]
    for a,b in ranges:
        body=read(a,b-a);ins=list(md.disasm(body,a))
        require(sum(i.size for i in ins)==len(body),f'instruction boundary {a:x}..{b:x}')
        windows.append({'start':hex(a),'end':hex(b),'sha256':sha(body),
                        'instructions':[[hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str] for i in ins]})
    # Focused, already established route; these edges are not new coverage.
    edges=[(0x595b0e7,0x50d9c50),(0x50d9f55,0x57c3920),(0x57c3950,0x4d51ec0),
           (0x4d51f3f,0x4e253d0),(0x4e25521,0x57d3a40),(0x57d3a93,0x4e2a0f0),
           (0x4e2a252,0x57c3d80),(0x57c3fdc,0x4d518c0),(0x4d5193f,START)]
    edge_records=[]
    for site,dest in edges:
        b=read(site,5);require(b[0]==0xe8 and site+5+int.from_bytes(b[1:],'little',signed=True)==dest,'call edge')
        edge_records.append({'site':hex(site),'target':hex(dest),'hex':b.hex()})
    rels={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    calls=[]
    instructions=list(md.disasm(read(START,END-START),START));boundaries={i.address for i in instructions}
    for i in instructions:
        if i.mnemonic.startswith('j'):
            require(i.operands[0].type==2 and i.operands[0].imm in boundaries,'local CFG destination')
        if i.mnemonic=='call':
            if i.operands[0].type==2:
                calls.append({'site':hex(i.address),'target':hex(i.operands[0].imm)})
            else:
                require(i.reg_name(i.operands[0].mem.base)=='rip','known indirect call form')
                slot=i.address+i.size+i.operands[0].mem.disp;r=rels[slot]
                require(r['r_info_type']==8,'relative callee slot')
                calls.append({'site':hex(i.address),'slot':hex(slot),'target':hex(r['r_addend'])})
    require(rels[0x64e7468]['r_addend']==0x595aff0 and rels[0x64e7468]['r_info_type']==8,'startup gate')
    fields=[]
    for i in range(3):
        va=0x64aa878+16*i;r=rels[va];n=int.from_bytes(read(va+8,8),'little')
        require(r['r_info_type']==8,'field pointer relocation')
        fields.append({'slot':hex(va),'pointer':hex(r['r_addend']),'length':n,'text':read(r['r_addend'],n).decode()})
    require([x['text'] for x in fields]==['vts','hf','oqf'],'fields')
    # Pin both packed constants used by the unsigned integer conversion.
    constants=[{'va':hex(a),'hex':read(a,16).hex()} for a in [0x451210,0x450170]]
    require(constants[0]['hex']=='00003043000030450000000000000000' and constants[1]['hex']=='00000000000030430000000000003045','conversion constants')
    at={int(a,16):t for a,_,t in windows[0]['instructions']}
    for a,t in {0x4e24ad1:'cmp rcx, rdx',0x4e24bc4:'cmp rax, rcx',
                0x4e24bdc:'cmp rcx, 1',0x4e24be5:'cvtsi2sd xmm1, rax',
                0x4e24ca2:'cmp rax, 2',0x4e24d1b:'cmp r14, 3'}.items():
        require(at[a]==t,'predicate')
    return {'target_sha256':DIGEST,'fde':f,'lsda':lsda,'windows':windows,'edges':edge_records,
            'fields':fields,'conversion_constants':constants,'native_calls':calls,
            'inputs':{x:sha((R/x).read_bytes()) for x in ['tools/fde_extents.py','tools/elf_index.py']}},read(START,END-START)

def fbits(value):return int.from_bytes(struct.pack('<d',float(value)),'little')
def unsigned_bits(value):
    # Algebra from the two packed constants: low32 + high32*2**32.
    # This is a static numerical reference, not an instruction interpreter.
    lo=struct.unpack('<d',struct.pack('<Q',0x4330000000000000|(value&0xffffffff)))[0]-2.0**52
    hi=struct.unpack('<d',struct.pack('<Q',0x4530000000000000|(value>>32)))[0]-2.0**84
    result=fbits(hi+lo)
    require(result==fbits(value),'unsigned conversion algebra')
    return result
def expected(x):
    n,a,b,c,cap,nt,bits,ot=x;events=[];out=[FILL]*7;used=0;own=False
    def err(e):out[:2]=[2,e]
    def length(k,excess=False):events.append(f'length:{k}:{str(excess).lower()}');err(1000+k)
    def release():
        if cap==MIN:events.append('drop-special:111')
        elif cap:events.append(f'free:111:{cap*40&MASK}:0')
    # Decision table derived from the pinned compares, stores and calls.
    if n==0:length(0)
    else:
        used=1
        if a==ABSENT:length(0)
        else:
            events.append('map')
            if cap==MIN+1:err(111)
            else:
                own=True
                if n==1:length(1)
                else:
                    used=2
                    if b==ABSENT:length(1)
                    elif b!=MIN+2:
                        events+=['invalid','drop-value'];err(555)
                    else:
                        hf=unsigned_bits(bits) if nt==0 else fbits(bits-(1<<64) if bits>=MIN else bits) if nt==1 else bits
                        if n==2:length(2)
                        else:
                            used=3
                            if c==ABSENT:length(2)
                            else:
                                events.append('optional')
                                if ot==2:err(444)
                                else:
                                    out=[ot,444,cap,111,222,333,hf]
                                    if n==3:own=False
                                    else:length(n,True);events.append('drop-complete')
    if own:release()
    events.append(f'rest:{used}:{n}')
    return ','.join(map(str,out))+'|'+','.join(events)

def cases():
    payloads=[0,1,(1<<53)-1,1<<53,(1<<53)+1,MIN-1,MIN,MASK,0x8000000000000000,0x7ff8000000000001,0x7ff0000000000001]
    rows=[]
    for k,(n,absence,cap,nt,ot) in enumerate(itertools.product([0,1,2,3,4,8],range(8),[0,1,5,MIN,MIN+1],[0,1,2,3],[0,1,2])):
        a,b,c=[ABSENT if absence&(1<<i) else [0,MIN+2,0][i] for i in range(3)]
        rows.append((n,a,b,c,cap,nt,payloads[k%len(payloads)],ot))
    payloads += sorted({((1<<k)+d)&MASK for k in range(64) for d in [-1,0,1]})
    rows += [(3,0,MIN+2,0,5,nt,bits,ot) for nt,bits,ot in itertools.product([0,1,2,3],payloads,[0,1,2])]
    rows += [(n,0,b,0,cap,0,1,0) for n,b,cap in itertools.product([2,3,4],[0,MIN,MIN+1,MIN+3,MIN+4],[0,5,MIN])]
    return rows

def save(name,b):
    if isinstance(b,str):b=b.encode()
    if name.endswith('.gz'):b=gzip.compress(b,mtime=0)
    if '--record' in sys.argv:(P/name).write_bytes(b)

def main():
    # Check local source/evidence integrity even in a stand-alone relocated copy.
    if '--record' not in sys.argv:
        for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            digest,name=line.split('  ',1);require(sha((P/name).read_bytes())==digest,'manifest '+name)
    evidence,body=inspect((R/'artifacts/node/115/hl-node').read_bytes())
    if '--record' in sys.argv:(P/'evidence.json').write_text(json.dumps(evidence,indent=2)+'\n', encoding="utf-8")
    require(evidence==json.loads((P/'evidence.json').read_text(encoding="utf-8")),'frozen evidence')
    for i in range(len(body)):
        b=bytearray(body);b[i]^=1;require(sha(b)!=evidence['windows'][0]['sha256'],'fingerprint corruption')
    rust=['rustc','+1.95.0','--edition=2024','-C','opt-level=2']
    run(rust+['--test',str(P/'sequence.rs'),'-o',str(S/'tests')])
    testlog=run([str(S/'tests')]);print(testlog,end='');save('rust-tests.log',testlog)
    run(rust+[str(P/'sequence.rs'),'-o',str(S/'probe')])
    rows=cases();stdin=''.join(' '.join(map(str,x))+'\n' for x in rows)
    oracle=[expected(x) for x in rows]
    actual=run([str(S/'probe')],input=stdin).splitlines()
    require(len(actual)==len(rows),'row count')
    diffs=[i for i,(a,b) in enumerate(zip(actual,oracle)) if a!=b]
    require(not diffs,f'boundary mismatch {diffs[:3]}')
    table='input\texpected\tactual\n'+''.join(' '.join(map(str,x))+'\t'+e+'\t'+a+'\n' for x,e,a in zip(rows,oracle,actual))
    save('comparison.tsv.gz',table)
    source=(P/'sequence.rs').read_text(encoding="utf-8")
    mutants={
        'sentinel':('v[0]==0x8000_0000_0000_0005','v[0]==0x8000_0000_0000_0004'),
        'map-error':('map[0]==0x8000_0000_0000_0001','map[0]==0x8000_0000_0000_0000'),
        'number-kind':('second[0]!=0x8000_0000_0000_0002','second[0]!=0x8000_0000_0000_0003'),
        'unsigned-as-signed':('(second[2] as f64)','((second[2] as i64) as f64)'),
        'narrow-signed':('second[2] as i64','second[2] as i32'),
        'canonicalize-nan':('_ => second[2],','_ => if f64::from_bits(second[2]).is_nan() { f64::NAN.to_bits() } else { second[2] },'),
        'optional-error':('oqf[0]==2','oqf[0]==1'),
        'exact-length':('input.len()!=3','input.len()<3'),
        'forget-map':('self.h.drop_map(v);','let _ = v;'),
        'forget-complete':('self.h.drop_complete(v);','let _ = v;'),
        'retain-rejected-value':('self.h.drop_value(self.value);','let _ = self.value;'),
    }
    mutation_logs=[]
    for name,(before,after) in mutants.items():
        require(before in source,'mutation anchor')
        path=S/(name.replace('-','_')+'.rs');path.write_text(source.replace(before,after,1), encoding="utf-8")
        exe=S/name;run(rust+[str(path),'-o',str(exe)])
        got=run([str(exe)],input=stdin).splitlines()
        bad=[i for i,(a,b) in enumerate(zip(got,oracle)) if a!=b]
        require(len(got)==len(rows) and bad,'surviving mutant '+name)
        i=bad[0];mutation_logs.append(f'{name}: {len(bad)} differences; input={rows[i]}\nexpected={oracle[i]}\nactual={got[i]}\n')
    save('mutations.log','\n'.join(mutation_logs))
    print(f'{len(rows)} static-contract/Rust comparisons; {len(mutants)} source mutants rejected; {len(body)} fingerprint controls')
    result={'comparisons':len(rows),'mismatches':0,'rust_tests':5,'source_mutants':len(mutants),'fingerprint_controls':len(body),
            'rustc':run(['rustc','+1.95.0','--version']).strip(),'python':sys.version.split()[0],
            'objdump':run(['objdump','--version']).splitlines()[0],
            'kind':'static contract vs independent Rust; not native execution or instruction identity'}
    save('results.json',json.dumps(result,indent=2)+'\n')
if __name__=='__main__':main()
