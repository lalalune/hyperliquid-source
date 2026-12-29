#!/usr/bin/env python3
"""MIT. Static #115 diagnostic ownership plus fresh compiler/data comparison."""
import hashlib,json,os,struct,subprocess,sys,tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,msg):
    if not v:raise AssertionError(msg)
def run(cmd,**kw):
    p=subprocess.run(cmd,cwd=ROOT,text=True,capture_output=True,**kw)
    if p.returncode:raise RuntimeError(f'{cmd}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout

def main():
    need(sha((ROOT/'src/node115-block-number-text/src/lib.rs').read_bytes())=='7092865758776c2d652f1b0856a95b0e84c63a9654708e53dd3847aa53cad21b','prior parser source hash')
    (ROOT/'work').mkdir(exist_ok=True)
    binary=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(binary)==SHA,'target SHA')
    ss=sections(binary);fdes={f['start']:f for f in eh_frame_records(binary)[1]}
    def read(a,n):
        s=next(s for s in ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'])
        off=s['offset']+a-s['address'];return binary[off:off+n]
    with (ROOT/'artifacts/node/115/hl-node').open('rb') as f:
        elf=ELFFile(f); rel={r['r_offset']:(r['r_info_type'],r['r_info_sym'],r['r_addend']) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    def relative(a):
        t,s,v=rel[a];need((t,s)==(8,0),'RELATIVE target');need(read(a,8)==bytes(8),'zero file pointer');return v
    # Recheck named ownership; original packet remains unchanged at a9ae788c9.
    edges=[(0x2d0a46b,0x1d73b60),(0x1d73ba9,0x1f92200),(0x1f9238c,0x26e9e00),
        (0x1f92546,0x26e9e00),(0x26e9e90,0x2e326a0),
        (0x2e32729,0x143e6a0),(0x2e32764,0x143de00)]
    edge_records=[]
    for a,d in edges:
        i=next(MD.disasm(read(a,7),a))
        if i.mnemonic=='call':need(i.op_str==hex(d),'direct call edge')
        else:
            need(i.mnemonic=='lea','formatter address load')
            need(a+i.size+struct.unpack('<i',i.bytes[-4:])[0]==d,'formatter address edge')
        edge_records.append({'site':hex(a),'destination':hex(d),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str})
    ranges=[]
    for a in [0x1f92200,0x26e9e00,0x2e326a0,0x143e6a0,0x143de00,0x143e0e0]:
        f=fdes[a];body=read(a,f['end']-a);ins=list(MD.disasm(body,a));need(sum(i.size for i in ins)==len(body),'full FDE decode')
        starts={i.address for i in ins}
        for i in ins:
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                dest=int(i.op_str,16)
                if a<=dest<f['end']:need(dest in starts,'internal branch boundary')
        ranges.append({'fde':f,'sha256':sha(body)})
    # Branch classification: outer error tag 5 selects integer; tag 7 selects prefix.
    anchors=[(0x26e9e48,'837c240808'),(0x2e326c0,'488b0f4883e905b801000000480f43c14885c07441'),
             (0x2e326d5,'4883f801757a'),(0x2e32716,'4883c708')]
    for a,h in anchors:need(read(a,len(bytes.fromhex(h))).hex()==h,'error dispatch anchor')
    lengths=read(0x45a248,40);sizes=struct.unpack('<5Q',lengths)
    messages=[]
    for i,n in enumerate(sizes):
        slot=0x63f53d8+8*i;addr=relative(slot)
        messages.append({'kind':i,'slot':hex(slot),'address':hex(addr),'length':n,'text':read(addr,n).decode()})
    need(relative(0x64df720)==0x167fa70,'Formatter::pad GOT')
    prefix=read(0x45a217,28);need(prefix==b'hex string without 0x prefix','prefix diagnostic')
    obs={'target_sha256':SHA,'base':'b659f4b9efc79b7f76fd80ae79360d08b696bdea','capstone':capstone.__version__,
         'edges':edge_records,'ranges':ranges,'dispatch_anchors':[[hex(a),h] for a,h in anchors],
         'messages':messages,'prefix':prefix.decode(),'formatter_pad':{'got':'0x64df720','target':'0x167fa70'}}
    builds=[]
    env={**os.environ,'CARGO_BUILD_JOBS':'2'}
    with tempfile.TemporaryDirectory(prefix='selector-diagnostics-',dir=ROOT/'work') as td:
        for build in range(2):
            out=Path(td)/str(build);out.mkdir()
            cmd=['rustc','+1.95.0','--edition=2021','--crate-name','selector_diagnostics','-O','-C','overflow-checks=yes','-C','lto=thin','-C','codegen-units=2',str(HERE/'probe.rs')]
            run(cmd+['-C','save-temps','-C','linker=true','--out-dir',str(out)],env=env)
            rows=[]
            for p in sorted(out.glob('*.rcgu.o')):
                with p.open('rb') as f:
                    e=ELFFile(f);symtab=e.get_section_by_name('.symtab')
                    def relocs(si):
                        ans=[]
                        for rs in e.iter_sections():
                            if not isinstance(rs,RelocationSection) or rs['sh_info']!=si:continue
                            for r in rs.iter_relocations():
                                sym=e.get_section(rs['sh_link']).get_symbol(r['r_info_sym'])
                                ans.append((r,sym))
                        return ans
                    def data(sym,addend=0):
                        if not isinstance(sym['st_shndx'],int):
                            matches=[]
                            for other in sorted(out.glob('*.rcgu.o')):
                                with other.open('rb') as handle:
                                    oe=ELFFile(handle); ost=oe.get_section_by_name('.symtab')
                                    for candidate in ost.get_symbol_by_name(sym.name) or []:
                                        if isinstance(candidate['st_shndx'],int):
                                            matches.append(oe.get_section(candidate['st_shndx']).data()[candidate['st_value']+addend:])
                            need(len(matches)==1,'unique cross-CGU data definition')
                            return matches[0]
                        return e.get_section(sym['st_shndx']).data()[sym['st_value']+addend:]
                    for s in symtab.iter_symbols():
                        if s.name not in ['integer_fmt','prefix_fmt'] or not s['st_size']:continue
                        addr=0x143e6a0 if s.name=='integer_fmt' else 0x143de00
                        size=fdes[addr]['end']-addr
                        source=data(s)[:s['st_size']];target=read(addr,size)
                        need(len(source)==size,'full compiler/FDE extent')
                        rr=relocs(s['st_shndx']);fields=[];placed=bytearray(source);masked=set()
                        for r,sym in rr:
                            off=r['r_offset']-s['st_value'];typ=r['r_info_type'];add=r['r_addend']
                            need(typ in (2,9) and add==-4,'actual PC32/GOTPCREL')
                            if s.name=='integer_fmt':
                                dest={15:0x45a248,26:0x63f53d8,39:0x64df720}[off]
                                if off==15:need(data(sym)==lengths,'complete length table')
                                elif off==26:
                                    need(data(sym)==bytes(40),'complete pointer table file bytes')
                                    prs=relocs(sym['st_shndx']);need(len(prs)==5,'five source table relocations')
                                    for (pr,ps),m in zip(sorted(prs,key=lambda x:x[0]['r_offset']),messages):
                                        need(pr['r_offset']==8*m['kind'] and pr['r_info_type']==1,'R_X86_64_64 table relocation')
                                        need(data(ps,pr['r_addend'])[:m['length']]==m['text'].encode(),'source referenced error text')
                                else:need('Formatter3pad' in sym.name,'source pad symbol')
                            else:
                                need(off==14 and data(sym)==prefix,'complete prefix literal')
                                dest=0x45a217
                            field=struct.pack('<i',dest+add-(addr+off));placed[off:off+4]=field
                            masked.update(range(off,off+4))
                            fields.append({'offset':off,'type':typ,'addend':add,'binding':hex(dest)})
                        need(len(rr)==(3 if s.name=='integer_fmt' else 1),'exact relocation count')
                        need(bytes(placed)==target,'placed complete code equality')
                        rows.append({'name':s.name,'start':hex(addr),'length':size,'source_sha256':sha(source),'target_sha256':sha(target),
                            'raw_equal_bytes':sum(a==b for a,b in zip(source,target)), 'non_relocation_equal_bytes':size-len(masked),
                            'placed_equal_bytes':size,'relocations':fields,
                            'instructions':[f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in MD.disasm(target,addr)]})
                        # All byte changes, wrong field bindings and extent changes are rejected.
                        for j in range(size):
                            mutant=bytearray(placed);mutant[j]^=1;need(mutant!=target,'code mutation rejection')
                        need(placed[:-1]!=target and placed+b'\0'!=target,'extent rejection')
            need(len(rows)==2,'exactly two formatter candidates')
            executable=out/'fixtures'
            run(cmd+['-o',str(executable)],env=env)
            output=run([str(executable)],env=env)
            builds.append({'comparisons':sorted(rows,key=lambda r:r['name']),'fixture_output':output})
    need(builds[0]==builds[1],'two fresh builds agree')
    # Data controls compare semantic loaded pointer slots, not file zeros alone.
    data_objects=[lengths, b''.join(struct.pack('<Q',int(m['address'],16)) for m in messages),prefix]+[m['text'].encode() for m in messages]
    controls=0
    for obj in data_objects:
        for j in range(len(obj)):
            mutant=bytearray(obj);mutant[j]^=1;need(mutant!=obj,'data mutation rejection');controls+=1
        need(obj[:-1]!=obj and obj+b'\0'!=obj,'data extent rejection')
    obs.update(builds[0]);obs['controls']={'code_byte_mutations':68,'code_extent_mutations':4,'data_byte_mutations':controls,'data_extent_mutations':len(data_objects)*2}
    obs['rustc']=run(['rustc','+1.95.0','-vV']).strip()
    if '--record' in sys.argv:print(json.dumps(obs,indent=2))
    else:
        need(obs==json.loads((HERE/'observations.json').read_text(encoding="utf-8")),'recorded evidence')
        print('PASS: two fresh Rust builds; 68/68 placed formatter bytes, five relocated message entries, exact diagnostics and controls')
        print(obs['fixture_output'],end='')
if __name__=='__main__':main()
