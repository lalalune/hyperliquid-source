#!/usr/bin/env python3
"""MIT. Fresh Rust table comparison; target is only parsed as ELF data."""
import hashlib, io, json, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

def need(ok, message):
    if not ok:
        raise ValueError(message)

def digest(b): return hashlib.sha256(b).hexdigest()

def target(b, fs):
    elf = ELFFile(io.BytesIO(b))
    def off(a, n=1):
        for s in elf.iter_sections():
            if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= a and a+n <= s['sh_addr']+s['sh_size']:
                return s['sh_offset']+a-s['sh_addr']
        raise ValueError('VA extent')
    def data(a,n):
        p=off(a,n); return b[p:p+n]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail=True
    bodies=[]; ins={}
    for a,z in [(0x446a860,0x446a8d2),(0x4469de0,0x446a859),(0x446ab10,0x446ad57)]:
        f=next(f for f in fs if f['start']==a)
        need(f['end']==z,'complete FDE extent')
        raw=data(a,z-a); ii=list(md.disasm(raw,a))
        need(sum(i.size for i in ii)==len(raw),'complete decode')
        ins.update({i.address:i for i in ii})
        bodies.append(dict(start=hex(a),end=hex(z),file_offset=hex(off(a)),sha256=digest(raw),fde=hex(f['fde']),cie=hex(f['cie'])))
    checks={
      0x446a873:('movzx','ecx, sil'),0x446a877:('mov','r14, qword ptr [rax + rcx*8]'),
      0x446a882:('movsxd','r13, dword ptr [r15 + rcx*4]'),0x446a897:('add','r15, r13'),
      0x446a89d:('mov','rsi, r15'),0x446a8a0:('mov','rdx, r14'),
      0x446a8a9:('mov','qword ptr [rbx + 8], r14'),0x446a8ad:('mov','qword ptr [rbx + 0x10], r12'),
      0x446a8b1:('mov','qword ptr [rbx + 0x18], r14'),0x446a8b5:('mov','word ptr [rbx], 0xf0'),
      0x446a22a:('cmp','al, 3'),0x446a22c:('jne','0x446a30b'),
      0x446a30b:('movzx','esi, al'),0x446a316:('call','0x446a860')}
    for a,pair in checks.items(): need((ins[a].mnemonic,ins[a].op_str)==pair,f'contract {a:x}')
    def rip(a):
        i=ins[a]; m=i.operands[-1].mem
        need(i.reg_name(m.base)=='rip','RIP addressing')
        return a+i.size+m.disp
    length_va,offset_va=rip(0x446a86c),rip(0x446a87b)
    need((length_va,offset_va)==(0x7d35d0,0x7d35e8),'table addresses')
    lens=data(length_va,24); offsets=data(offset_va,12)
    lengths=struct.unpack('<3Q',lens); deltas=struct.unpack('<3i',offsets)
    need(lengths==(53,25,48),'three complete length entries')
    strings=[]; rows=[]
    for k,(n,d) in enumerate(zip(lengths,deltas)):
        a=offset_va+d; s=data(a,n); strings.append(s)
        rows.append(dict(selector=k,length=n,signed_delta=d,string_va=hex(a),file_offset=hex(off(a)),text=s.decode('ascii'),sha256=digest(s)))
    rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    edges=[]
    for a,expected in [(0x446a224,0x446ab10),(0x446a889,0x6355830),(0x446a8cc,0x141e264)]:
        slot=rip(a); r=rel[slot]
        need(r['r_info_type']==8 and r['r_info_sym']==0 and r['r_addend']==expected,'linked edge')
        edges.append(dict(site=hex(a),slot=hex(slot),destination=hex(expected)))
    slot=rip(0x446a8a3);r=rel[slot]
    need(r['r_info_type']==6,'memcpy GLOB_DAT')
    name=elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name
    need(name=='memcpy','copy helper')
    edges.append(dict(site=hex(0x446a8a3),slot=hex(slot),destination=name))
    sites=sorted({a for a in ins if 0x446a860<=a<0x446a8d2}|set(checks)|{0x446a86c,0x446a87b,0x446a224,0x446a889,0x446a8a3,0x446a8cc})
    text='va\tbytes\tinstruction\n'+''.join(f'{a:#x}\t{ins[a].bytes.hex()}\t{ins[a].mnemonic} {ins[a].op_str}'.rstrip()+'\n' for a in sites)
    return dict(bodies=bodies,edges=edges,rows=rows,length_va=hex(length_va),offset_va=hex(offset_va),length_bytes=lens.hex(),offset_bytes=offsets.hex(),string_bytes=[s.hex() for s in strings]),text,off,(lens,offsets,strings)

def source(path):
    elf=ELFFile(io.BytesIO(path.read_bytes()))
    symbols=elf.get_section_by_name('.symtab')
    fn=next(s for s in symbols.iter_symbols() if s['st_info']['type']=='STT_FUNC' and 'name_error_text' in s.name)
    idx=fn['st_shndx']
    rel=next(s for s in elf.iter_sections() if s['sh_type']=='SHT_RELA' and s['sh_info']==idx)
    rs=list(rel.iter_relocations());need(len(rs)==2,'two compiler table references')
    tables=[]
    for r in rs:
        need(r['r_info_type']==2 and r['r_addend']==-4,'compiler PC32 table reference')
        sym=symbols.get_symbol(r['r_info_sym']);tables.append((sym['st_shndx'],elf.get_section(sym['st_shndx'])))
    (li,ls),(oi,os)=tables
    need(ls['sh_size']==24 and os['sh_size']==12,'complete compiler table sizes')
    rel=next(s for s in elf.iter_sections() if s['sh_type']=='SHT_RELA' and s['sh_info']==oi)
    rs=list(rel.iter_relocations());need(len(rs)==3,'three compiler string relocations')
    strings=[]; records=[]
    for k,r in enumerate(rs):
        need(r['r_info_type']==2 and r['r_offset']==k*4 and r['r_addend']==k*4,'PC32 table-base addend')
        sym=symbols.get_symbol(r['r_info_sym']);s=elf.get_section(sym['st_shndx'])
        need(sym['st_value']==0,'whole string symbol')
        strings.append(s.data())
        records.append(dict(offset=r['r_offset'],type='R_X86_64_PC32',addend=r['r_addend'],section=s.name,length=s['sh_size']))
    return ls.data(),os.data(),strings,records

def compare(t,s,anchors,base=0x7d35e8):
    lens,offsets,strings=t
    sl,so,ss,rr=s
    need(sl==lens,'length table comparison')
    need(ss==strings,'complete pointed-to string comparison')
    placed=bytearray(so)
    for r,address in zip(rr,anchors):
        # ELF S+A-P, with P at each four-byte entry, not at the table base.
        value=address+r['addend']-(base+r['offset'])
        struct.pack_into('<i',placed,r['offset'],value)
    need(bytes(placed)==offsets,'placed relative table comparison')
    return dict(data_bytes=162,raw_nonrelocated_equal=150,placed_relative_equal=12,
                raw_relative_equal=sum(a==b for a,b in zip(so,offsets)),masks=[],relocations=rr)

def main():
    b=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(digest(b)==SHA,'target digest')
    _,fs,_=fde_extents(b)
    rec,raw,off,t=target(b,fs)
    compiler=subprocess.check_output(['rustc','--version'],text=True).strip()
    need(compiler.startswith('rustc 1.95.0 '),'pinned rustc')
    with tempfile.TemporaryDirectory(prefix='dex-name-data-',dir=ROOT/'work') as d:
        p=Path(d);builds=[]
        for i in range(2):
            out=p/f'build{i}.o'
            subprocess.run(['rustc','--edition=2021','--crate-name','dex_name_data','--crate-type','lib','--emit=obj','-C','opt-level=3','-C','relocation-model=pic',str(HERE/'name.rs'),'-o',str(out)],check=True)
            builds.append(out.read_bytes())
        need(builds[0]==builds[1],'two fresh deterministic object builds')
        s=source(p/'build0.o')
        # Locate the complete ordered string cluster, without consulting the
        # target offset table. The middle string alone has six occurrences.
        ro=ELFFile(io.BytesIO(b)).get_section_by_name('.rodata')
        rb=ro.data(); cluster=b''.join(s[2]); hits=[]; start=0
        while True:
            at=rb.find(cluster,start)
            if at<0: break
            hits.append(at); start=at+1
        need(len(hits)==1,'unique complete source string cluster')
        address=ro['sh_addr']+hits[0]; anchors=[]
        for string in s[2]:
            anchors.append(address); address+=len(string)
        comparison=compare(t,s,anchors)
        comparison['independent_string_anchors']=[hex(a) for a in anchors]
        exe=p/'tests'
        subprocess.run(['rustc','--edition=2021','--test',str(HERE/'name.rs'),'-o',str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
        rejected=[]
        def negative(name,fn):
            try: fn()
            except (ValueError,UnicodeDecodeError,struct.error): rejected.append(name);return
            raise ValueError('accepted negative: '+name)
        for label,va in [('length-entry',0x7d35d8),('offset-entry',0x7d35ec),('string-content',0x7d233f),('selector-guard',0x446a22b),('signed-load',0x446a884),('output-tag',0x446a8b8)]:
            changed=bytearray(b);changed[off(va)]^=1
            negative(label,lambda changed=changed: compare(target(bytes(changed),fs)[3],s,anchors))
        negative('wrong-table-base',lambda:compare(t,s,anchors,0x7d35e9))
        swapped=(s[0],s[1],[s[2][1],s[2][0],s[2][2]],s[3])
        negative('swapped-source-strings',lambda:compare(t,swapped,anchors))
        negative('truncated-source-table',lambda:compare(t,(s[0][:-1],*s[1:]),anchors))
        badfs=[dict(f,end=f['end']-1) if f['start']==0x446a860 else f for f in fs]
        negative('short-FDE',lambda:target(b,badfs))
        negative('whole-file-digest',lambda:need(digest(b[:-1])==SHA,'target digest'))
    rec.update(target_sha256=SHA,compiler=compiler,source_sha256=digest((HERE/'name.rs').read_bytes()),comparison=comparison,negative_controls=rejected)
    outputs={'observations.json':json.dumps(rec,indent=2)+'\n','contracts.tsv':raw}
    for name,text in outputs.items():
        if '--write' in sys.argv: (HERE/name).write_text(text, encoding="utf-8")
        else: need((HERE/name).read_text(encoding="utf-8")==text,'record equality: '+name)
    print(f'PASS: two fresh Rust builds; 162/162 data bytes (150 raw + 12 placed); {len(rejected)} rejected controls; 2 Rust tests')
    print('Static target only; no code identity or full component claim.')
if __name__=='__main__':main()
