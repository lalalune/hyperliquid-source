#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""No target execution or emulation. Static records and authored Rust only."""
import hashlib, io, itertools, json, pathlib, struct, subprocess, sys
sys.dont_write_bytecode=True
P=pathlib.Path(__file__).resolve().parent
R=P.parents[2]
S=P/'scratch'; S.mkdir(exist_ok=True)
sys.path.insert(0,str(R/'tools'))
from fde_extents import fde_extents
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
START,END=0x4e2a0f0,0x4e2a3bc
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MASK=(1<<64)-1;NONE=1<<63;FILL=0x5a5a5a5a5a5a5a5a
RECORD='--record' in sys.argv

def sha(b):return hashlib.sha256(b).hexdigest()
def require(x,msg):
    if not x:raise AssertionError(msg)
def run(a,**kw):return subprocess.run(a,check=True,text=True,capture_output=True,**kw).stdout

def inspect():
    data=(R/'artifacts/node/115/hl-node').read_bytes();require(sha(data)==DIGEST,'artifact identity')
    elf=ELFFile(io.BytesIO(data));rels={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    def read(a,n):
        for s in elf.iter_segments():
            if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
                o=s['p_offset']+a-s['p_vaddr'];return data[o:o+n]
        raise AssertionError('unmapped VA')
    _,fs,_=fde_extents(data);f=next(f for f in fs if f['start']==START);require(f['end']==END,'FDE extent')
    raw=read(f['lsda'],128);require(raw[:2]==b'\xff\x9b','LSDA encoding')
    def uleb(p):
        v=shift=0
        while True:
            b=raw[p];p+=1;v|=(b&127)<<shift
            if b<128:return v,p
            shift+=7;require(shift<64,'ULEB overflow')
    d,pos=uleb(2);type_end=pos+d;require(raw[pos]==1,'call-site encoding');n,pos=uleb(pos+1);end=pos+n;sites=[]
    while pos<end:
        row=[]
        for _ in range(4):v,pos=uleb(pos);row.append(v)
        sites.append(row)
    require(pos==end,'LSDA end')
    for site,landing in [(0x4e2a252,0x4e2a3a3),(0x4e2a274,0x4e2a3a1),
                         (0x4e2a2f3,0x4e2a37c),(0x4e2a310,0x4e2a37c),(0x4e2a329,0x4e2a377)]:
        row=next(r for r in sites if r[0]<=site-START<r[0]+r[1])
        require(START+row[2]==landing and row[3]==0,f'LSDA cleanup {site:x}')
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    ins=list(md.disasm(read(START,END-START),START));require(sum(i.size for i in ins)==END-START,'gap-free body')
    boundaries={i.address for i in ins};calls=[]
    for i in ins:
        if i.mnemonic.startswith('j'):require(i.operands[0].type==2 and i.operands[0].imm in boundaries,'CFG edge')
        if i.mnemonic=='call':
            if i.operands[0].type==2:calls.append({'site':hex(i.address),'target':hex(i.operands[0].imm)})
            else:
                m=i.operands[0].mem;require(i.reg_name(m.base)=='rip','call addressing');slot=i.address+i.size+m.disp
                r=rels[slot];require(r['r_info_type']==8,'callee relocation')
                calls.append({'site':hex(i.address),'slot':hex(slot),'target':hex(r['r_addend'])})
    at={i.address:i.mnemonic+' '+i.op_str for i in ins}
    predicates={0x4e2a11a:'cmp rsi, -1',0x4e2a124:'cmp rsi, -0x12',0x4e2a136:'and rcx, 0xfffffffffffffff0',
      0x4e2a14c:'cmp rsi, 0x10',0x4e2a15c:'imul rax, r12, 0x68',0x4e2a196:'cmp r14, rax',
      0x4e2a1e7:'cmp r12, 1',0x4e2a1fd:'cmp rsi, rax',0x4e2a25c:'mov byte ptr [rsp + 0x20], 0xb'}
    for a,t in predicates.items():require(at[a]==t,f'predicate {a:x}: {at[a]}')
    edges=[]
    for a,b in [(0x595b0e7,0x50d9c50),(0x50d9f55,0x57c3920),(0x57c3950,0x4d51ec0),
                (0x4d51f3f,0x4e253d0),(0x4e25521,0x57d3a40),(0x57d3a93,START),(0x4e2a252,0x57c3d80)]:
        bts=read(a,5);require(bts[0]==0xe8 and a+5+int.from_bytes(bts[1:],'little',signed=True)==b,'route call')
        edges.append({'site':hex(a),'target':hex(b),'hex':bts.hex()})
    require(rels[0x64e7468]['r_addend']==0x595aff0,'startup checker relocation')
    windows=[]
    for a,b in [(0x57d3a4c,0x57d3a98),(0x2af07aa,0x2af07da)]:
        bs=read(a,b-a);xs=list(md.disasm(bs,a));require(sum(i.size for i in xs)==len(bs),'route boundary')
        windows.append({'start':hex(a),'hex':bs.hex(),'instructions':[[hex(i.address),i.mnemonic+' '+i.op_str] for i in xs]})
    return {'artifact_sha256':DIGEST,'fde':f,'body_sha256':sha(read(START,END-START)),
      'instructions':[[hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str] for i in ins],
      'lsda':{'va':hex(f['lsda']),'hex':raw[:type_end].hex(),'sites':sites},'calls':calls,'route_edges':edges,'route_windows':windows,
      'inputs':{str(p):sha((R/p).read_bytes()) for p in [pathlib.Path('tools/fde_extents.py'),pathlib.Path('tools/elf_index.py')]}}

# Decision table independent of Rust ownership implementation, from native stores/calls.
def expected(case):
    n,k0,k1,m,p,fail=case;out=[FILL]*22;events=[];ok=True
    def emit(e):events.append(e);return e==fail
    if m==MASK:events=['overflow:0'];ok=False
    elif m>MASK-17:events=['overflow:1'];ok=False
    else:
        offset=((8*m+23)&MASK)&~15;size=(m+offset+17)&MASK
        if m and size:emit(f'free:{(65536-offset)&MASK}:{size}:{4 if size<16 else 0}')
        consumed=min(n,1)
        if not n or k0==NONE:
            ok=not emit('invalid:11')
            if ok:out[:2]=[7,0xeeee]
        elif n==1 or k1==NONE:
            consumed=min(n,2)
            ok=not emit(f'visit:{k0}:4096:3:100')
            if ok:out=[100^i for i in range(22)]
        else:
            consumed=2
            if k1:emit(f'free:4352:{k1}:0')
            ok=not emit('value:101')
            if ok:
                ok=not emit('invalid:11')
                if ok:out[:2]=[7,0xeeee]
            if emit('value:100'):ok=False
            if k0:emit(f'free:4096:{k0}:0')
        emit(f'iter:8:{p}:{(p+104*consumed)&MASK}:{(p+104*n)&MASK}')
    return str(int(ok))+'|'+','.join(map(str,out))+'|'+','.join(events)

def cases():
    masks=[0,1,2,7,15,16,(1<<61)-1,MASK-18,MASK-17,MASK-16,MASK]
    # Solve the native wrapping formula for tiny sizes; retain only the
    # matching parity branch. These are invalid-allocation arithmetic controls.
    for size in [0,1,8,15,16]:
        for add,parity in [(33,0),(25,1)]:
            m=((size-add)*pow(9,-1,1<<64))&MASK
            if m%2==parity and m<=MASK-17:masks.append(m)
    result=list(itertools.product([0,1,2,3],[0,5,NONE],[0,6,NONE],sorted(set(masks)),[1024,MASK-100],['-']))
    for n,k0,k1 in itertools.product([0,1,2,3],[0,5,NONE],[0,6,NONE]):
        for fail in ['invalid:11','value:101','value:100',f'visit:{k0}:4096:3:100']:
            result.append((n,k0,k1,0,1024,fail))
    return result

def build(source,output,test=False):
    args=['rustc','+1.95.0','--edition=2024','-C','opt-level=2','--remap-path-prefix',str(R)+'=.']
    if test:args+=['--test']
    run(args+[str(source),'-o',str(output)])

def main():
    ev=inspect()
    if RECORD:(P/'evidence.json').write_text(json.dumps(ev,indent=2)+'\n', encoding="utf-8")
    else:require(ev==json.loads((P/'evidence.json').read_text(encoding="utf-8")),'frozen evidence')
    # Evidence fingerprint controls only: distinct from the behavioral mutants.
    body=b''.join(bytes.fromhex(x[1]) for x in ev['instructions'])
    for i in range(len(body)):
        bad=bytearray(body);bad[i]^=1;require(sha(bad)!=ev['body_sha256'],'corruption control')
    print('Static FDE/CFG/LSDA/call records passed; 716 byte-integrity controls')
    build(P/'map.rs',S/'tests',True);unit=run([str(S/'tests')]);print(unit.strip())
    if RECORD:(P/'rust-tests.log').write_text(unit.strip()+'\n', encoding="utf-8")
    build(P/'map.rs',S/'candidate');cs=cases();stdin=''.join(' '.join(map(str,c))+'\n' for c in cs)
    want=[expected(c) for c in cs];got=run([str(S/'candidate')],input=stdin).splitlines()
    require(len(got)==len(want),'row count')
    for i,(a,b) in enumerate(zip(want,got)):require(a==b,f'case {cs[i]} expected {a} got {b}')
    print(f'PASS {len(cs)} Rust/static-decision-table comparisons')
    if RECORD:
        for start in range(0,len(cs),200):
            lines=['input\texpected\tactual']+[f'{cs[i]}\t{want[i]}\t{got[i]}' for i in range(start,min(start+200,len(cs)))]
            (P/f'comparison-{start//200:02}.tsv').write_text('\n'.join(lines)+'\n', encoding="utf-8")
    src=(P/'map.rs').read_text(encoding="utf-8")
    mutations=[('mask-limit','mask > u64::MAX - 17','mask > u64::MAX - 16'),
      ('layout-round','& !15','& !7'),('layout-flags','if size < 16 { 4 }','if size < 16 { 0 }'),
      ('zero-layout','if size != 0','if true'),('sentinel','const NONE: u64 = 1 << 63','const NONE: u64 = (1 << 63) + 1'),
      ('stride','wrapping_mul(104)','wrapping_mul(96)'),('cursor','wrapping_add(104)','wrapping_add(96)'),
      ('error-tag','out[0] = 7','out[0] = 6'),('key-ownership','key.live = false','key.live = true'),
      ('value-ownership','value.live = false','value.live = true'),('drop-order','drop(value);\n        drop(key);','drop(key);\n        drop(value);')]
    logs=[]
    for name,old,new in mutations:
        require(old in src,'mutant anchor');path=S/f'mutant_{name.replace("-","_")}.rs';path.write_text(src.replace(old,new), encoding="utf-8")
        build(path,S/'mutant');bad=run([str(S/'mutant')],input=stdin).splitlines()
        mismatches=[i for i,(a,b) in enumerate(zip(want,bad)) if a!=b]
        require(mismatches,f'survived {name}')
        i=mismatches[0];logs.append({'mutant':name,'mismatches':len(mismatches),'first_input':cs[i],'expected':want[i],'actual':bad[i]})
    print(f'PASS {len(logs)} semantic source mutants rejected')
    if RECORD:(P/'mutations.json').write_text(json.dumps(logs,indent=2)+'\n', encoding="utf-8")
    # Fresh native compilation comparison, with no operand masks or transplantation.
    with open(S/'candidate','rb') as stream:
        elf=ELFFile(stream);sym=next(s for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name=='decode_map')
        sec=elf.get_section(sym['st_shndx']);off=sym['st_value']-sec['sh_addr'];compiled=sec.data()[off:off+sym['st_size']]
    comparison={'target_bytes':len(body),'candidate_bytes':len(compiled),'target_sha256':sha(body),'candidate_sha256':sha(compiled),
                'raw_equal':body==compiled,'comparison':'complete extent; no masks; safe adapter ABI differs from native',
                'compiler':run(['rustc','+1.95.0','--version']).strip(),'flags':['--edition=2024','-C','opt-level=2','--remap-path-prefix','<repository-root>=.']}
    print(json.dumps(comparison))
    if RECORD:(P/'compiled-comparison.json').write_text(json.dumps(comparison,indent=2)+'\n', encoding="utf-8")
    else:require(comparison==json.loads((P/'compiled-comparison.json').read_text(encoding="utf-8")),'fresh compiler/path drift')
    # Python source/path independence check, not a Cargo or registry hash.
    require('/home/user/' not in src and str(R) not in src,'machine path in Rust')
    if not RECORD:
        for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            digest,name=line.split('  ',1);require(sha((P/name).read_bytes())==digest,'manifest '+name)
    print('PASS replay')
if __name__=='__main__':main()
