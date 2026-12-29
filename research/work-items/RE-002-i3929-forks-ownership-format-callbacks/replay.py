#!/usr/bin/env python3
"""MIT. Offline static compiler comparison; never executes generated/captured ELFs."""
import importlib.util, io, json, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
spec=importlib.util.spec_from_file_location('chunk', P.parent/'RE-002-i3929-forks-ownership-chunk-writer/replay.py')
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
read,sha,require,insns=c.read,c.sha,c.require,c.insns
GROUPS=[('vendor',0x6457020,0x2e6dd10,0x2e6cb60,0x2e6cc00),('fork',0x645b7c8,0x2e86a10,0x2e85270,0x2e85310)]

def build(d,negative=False,executable=False):
    d.mkdir()
    cmd=['rustc','--edition','2021','--crate-name','format_model','--crate-type', 'bin' if executable else 'cdylib','-C','opt-level=3','-C','overflow-checks=yes','-C','lto=thin','-C','save-temps',str(P/'model.rs'),'-o',str(d/'probe')]
    if negative:cmd+=['--cfg','negative']
    if executable:cmd+=['--cfg','executable']
    result=subprocess.run(cmd,capture_output=True,text=True)
    require(result.returncode==0,result.stderr)
    found={}
    for p in d.glob('*format_model*.o'):
        elf=ELFFile(io.BytesIO(p.read_bytes()));symbols=elf.get_section_by_name('.symtab')
        for s in symbols.iter_symbols():
            names=[n for n in ('write_char','write_fmt') if n in s.name]
            if not s['st_size'] or not names:continue
            name,=names;idx=s['st_shndx'];start=s['st_value'];size=s['st_size']
            rel=[]
            for section in elf.iter_sections():
                if section['sh_type']!='SHT_RELA' or section['sh_info']!=idx:continue
                syms=elf.get_section(section['sh_link'])
                for r in section.iter_relocations():
                    off=r['r_offset']-start
                    if not 0<=off<size:continue
                    target=syms.get_symbol(r['r_info_sym'])
                    require(r['r_info_type'] in (2,4,9) and r['r_addend']==-4,'relocation type/addend')
                    row=dict(offset=off,kind=r['r_info_type'],addend=-4,width=4,symbol=target.name)
                    if name=='write_fmt' and off==9:
                        data=elf.get_section(target['st_shndx']).data();pos=target['st_value']
                        row['vtable_header']=data[pos:pos+24].hex()
                        methods=[]
                        for sec in elf.iter_sections():
                            if sec['sh_type']!='SHT_RELA' or sec['sh_info']!=target['st_shndx']:continue
                            st=elf.get_section(sec['sh_link'])
                            for rr in sec.iter_relocations():
                                if not pos+24<=rr['r_offset']<pos+48:continue
                                ts=st.get_symbol(rr['r_info_sym']);label=ts.name
                                if not label:
                                    hits=[v.name for v in symbols.iter_symbols() if v['st_shndx']==ts['st_shndx'] and v['st_value']==ts['st_value']+rr['r_addend'] and v['st_size']]
                                    require(len(hits)==1,'vtable method symbol');label=hits[0]
                                require(rr['r_info_type']==1,'absolute vtable relocation')
                                methods.append(dict(offset=rr['r_offset']-pos,symbol=label))
                        row['vtable_methods']=methods
                    rel.append(row)
            require(name not in found,'unique callback')
            found[name]=dict(body_hex=elf.get_section(idx).data()[start:start+size].hex(),relocations=rel)
    require(set(found)=={'write_char','write_fmt'},'both callbacks retained')
    return found

def compare(row,body):
    source=bytes.fromhex(row['body_hex']);mask={i for r in row['relocations'] for i in range(r['offset'],r['offset']+4)}
    if len(source)!=len(body):return dict(accepted=False,source_length=len(source),target_length=len(body),reason='complete extent mismatch')
    diffs=[i for i,(a,b) in enumerate(zip(source,body)) if a!=b]
    nonrel=[i for i in diffs if i not in mask]
    return dict(accepted=not nonrel,source_length=len(source),target_length=len(body),raw_equal=len(body)-len(diffs),unmasked=len(body)-len(mask),raw_differences=diffs,unmasked_differences=nonrel)

def closure(im,vt,writer,char,fmt,char_body,fmt_body):
    require(struct.unpack('<QQQ',read(im,vt,24))==(0,20,1),'target vtable header')
    require([im.relative()[vt+i] for i in (24,32,40)]==[writer,char,fmt],'target vtable methods')
    got=char+153+struct.unpack_from('<i',char_body,149)[0]
    require(im.relative()[got]==writer,'character writer ownership')
    dest=fmt+13+struct.unpack_from('<i',fmt_body,9)[0]
    require(dest==vt,'format vtable ownership')
    shared=fmt+19+struct.unpack_from('<i',fmt_body,15)[0]
    require(shared==0x64df6f0 and im.relative()[shared]==0x1680500,'shared core formatter')
    return dict(char_got=hex(got),writer=hex(writer),format_vtable=hex(dest),core_got=hex(shared),core_formatter=hex(im.relative()[shared]))

def rejected(fn):
    try:fn()
    except (ValueError,KeyError):return True
    return False

def main():
    version=subprocess.check_output(['rustc','--version'],text=True).strip()
    require(version=='rustc 1.95.0 (59807616e 2026-04-14)','pinned compiler')
    blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();require(sha(blob)==c.common.SHA,'target digest');im=c.Image(blob)
    seeds=json.loads((ROOT/'research/catalogue/seed-candidates.json').read_text(encoding="utf-8"));require(seeds['binary_sha256']==c.common.SHA,'seed target')
    w=ROOT/'work/worker47';w.mkdir(parents=True,exist_ok=True);tmp=Path(tempfile.mkdtemp(prefix='format-',dir=w))
    pos=build(tmp/'positive-a');pos2=build(tmp/'positive-b');neg=build(tmp/'lowercase-negative',True);exe=build(tmp/'executable-control',executable=True)
    require(pos==pos2,'two-build determinism')
    require([r['offset'] for r in pos['write_char']['relocations']]==[149],'char relocation frontier')
    require([r['offset'] for r in pos['write_fmt']['relocations']]==[9,15],'fmt relocation frontier')
    vr=pos['write_fmt']['relocations'][0]
    require(vr['vtable_header']==struct.pack('<QQQ',0,20,1).hex(),'compiler vtable header')
    require([r['offset'] for r in vr['vtable_methods']]==[24,32,40],'compiler vtable slots')
    require(all(n in r['symbol'] for n,r in zip(('write_str','write_char','write_fmt'),vr['vtable_methods'])),'compiler vtable callback ordering')
    report=dict(target_sha256=c.common.SHA,rustc=version,capstone=c.common.capstone_version,source_sha256={n:sha((P/n).read_bytes()) for n in ('model.rs','append.rs')},two_builds_equal=True,compiler=pos,negative=neg,executable_control=exe,groups=[],controls={})
    mutated=0
    for owner,vt,writer,ch,fmt in GROUPS:
        leaves=[]
        for name,a,n in [('write_char',ch,157),('write_fmt',fmt,19)]:
            require(im.exact_fde(a)==(a,a+n),'complete FDE extent');body=read(im,a,n)
            positive=compare(pos[name],body);require(positive['accepted'],'positive compiler match')
            mask={i for r in pos[name]['relocations'] for i in range(r['offset'],r['offset']+4)}
            for i in range(n):
                if i in mask:continue
                bad=bytearray(body);bad[i]^=1;require(not compare(pos[name],bad)['accepted'],'unmasked mutation accepted');mutated+=1
            require(not compare(pos[name],body[:-1])['accepted'] and not compare(pos[name],body+b'\0')['accepted'],'extent controls')
            leaves.append(dict(name=name,start=hex(a),end=hex(a+n),file_offset=hex(im.offset(a)),body_sha256=sha(body),body_hex=body.hex(),positive=positive,negative=compare(neg[name],body),executable_control=compare(exe[name],body),disassembly=[f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in insns(body,a)]))
        cb,fb=read(im,ch,157),read(im,fmt,19)
        cl=closure(im,vt,writer,ch,fmt,cb,fb)
        other=GROUPS[1 if owner=='vendor' else 0]
        require(rejected(lambda:closure(im,other[1],writer,ch,fmt,cb,fb)),'swapped vtable control')
        require(rejected(lambda:closure(im,vt,other[2],ch,fmt,cb,fb)),'swapped writer control')
        bad=bytearray(cb);bad[149]^=1;require(rejected(lambda:closure(im,vt,writer,ch,fmt,bad,fb)),'GOT corruption')
        bad=bytearray(fb);bad[9]^=1;require(rejected(lambda:closure(im,vt,writer,ch,fmt,cb,bad)),'vtable displacement corruption')
        st,en=im.exact_fde(writer);locations=c.locations(im,insns(read(im,st,en-st),st))
        require(len(locations)==3 and all(x['owner']==owner for x in locations),'leaf owner witnesses')
        require(not leaves[0]['negative']['accepted'],'compiled semantic negative rejected')
        require(not leaves[0]['executable_control']['accepted'],'direct-call extent control rejected')
        report['groups'].append(dict(owner=owner,vtable=hex(vt),vtable_header_hex=read(im,vt,24).hex(),locations=locations,closure=cl,callbacks=leaves))
    report['controls']=dict(nonrelocation_single_bit_mutations_rejected=mutated,extent_mutations_rejected=8,swapped_owner_edges_rejected=4,masked_displacement_corruptions_rejected=4)
    # Static boundary calculation from observed UTF-8 branch thresholds; not target execution.
    rows=[]
    for scalar in (0,0x41,0x7f,0x80,0x7ff,0x800,0xd7ff,0xe000,0xffff,0x10000,0x10ffff):
        if scalar<0x80:b=[scalar]
        elif scalar<0x800:b=[0xc0|(scalar>>6),0x80|(scalar&63)]
        elif scalar<=0xffff:b=[0xe0|(scalar>>12),0x80|((scalar>>6)&63),0x80|(scalar&63)]
        else:b=[0xf0|(scalar>>18),0x80|((scalar>>12)&63),0x80|((scalar>>6)&63),0x80|(scalar&63)]
        require(bytes(b)==chr(scalar).encode('utf-8'),'boundary encoder oracle')
        rows.append(dict(scalar=hex(scalar),utf8=bytes(b).hex(),length=len(b)))
    report['static_boundaries']=rows
    st,en=im.exact_fde(0x1680500);report['shared_core_helper']=dict(start=hex(st),end=hex(en),body_sha256=sha(read(im,st,en-st)),independently_compared=False)
    output=json.dumps(report,sort_keys=True,indent=2)+'\n'
    if (P/'observations.json').exists():require(output==(P/'observations.json').read_text(encoding="utf-8"),'recorded observations replay')
    print(output,end='')
if __name__=='__main__':main()
