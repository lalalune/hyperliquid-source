#!/usr/bin/env python3
"""MIT. Offline compiler/body/table comparison; never executes captured code."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

PACKET=Path(__file__).resolve().parent
ROOT=PACKET.parents[2]

def require(ok, message):
    if not ok: raise ValueError(message)

def sha(b): return hashlib.sha256(b).hexdigest()

def read(elf,a,n):
    require(n>=0,'negative read')
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
            return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
    raise ValueError('unmapped read')

def relocations(e,name):
    s=e.get_section_by_name('.rela'+name)
    symbols=e.get_section(s['sh_link']); rows=[]
    for r in s.iter_relocations():
        sym=symbols.get_symbol(r['r_info_sym'])
        n=sym.name
        if not n and isinstance(sym['st_shndx'],int): n=e.get_section(sym['st_shndx']).name
        rows.append({'offset':r['r_offset'],'kind':r['r_info_type'],'addend':r['r_addend'],'symbol':n})
    return rows

def place(raw, rows, base, bindings):
    out=bytearray(raw); occupied=set()
    for r in rows:
        o=r['offset']
        require(0<=o<=len(out)-4 and not occupied.intersection(range(o,o+4)), 'relocation bounds/overlap')
        require(r['kind'] in (2,4,9) and raw[o:o+4]==b'\0'*4,'unexpected relocation field')
        occupied.update(range(o,o+4))
        v=bindings[r['symbol']]+r['addend']-(base+o)
        require(-(1<<31)<=v<1<<31,'relocation range')
        struct.pack_into('<i',out,o,v)
    return bytes(out)

def main():
    x=json.loads((PACKET/'inputs.json').read_text(encoding="utf-8"))
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(sha(raw)==x['target_sha256']=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301','artifact digest')
    e=ELFFile(io.BytesIO(raw))
    require(e['e_machine']=='EM_X86_64' and e.elfclass==64 and e.little_endian,'ELF identity')
    fdes={f['initial_location']:f['initial_location']+f['address_range'] for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
    start,end=x['start'],x['end'];require(fdes.get(start)==end,'complete FDE')
    target=read(e,start,end-start);require(target.hex()==x['body_hex'],'target body pin')
    table=read(e,x['table_address'],32);require(table.hex()==x['table_hex'],'table pin')
    paths=[x['table_address']+v-start for v in struct.unpack('<8i',table)]
    require(paths==[19,19,19,19,45,19,54,20],'tag paths')
    require(x['nested_target'] in fdes,'nested helper FDE')
    rel={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    require(rel[x['got_slot']]==x['got_target'] and x['got_target'] in fdes,'allocator GOT binding')
    cs=Cs(CS_ARCH_X86,CS_MODE_64)
    for c in x['callers']:
        require(fdes.get(c['start'])==c['end'],'caller FDE')
        body=read(e,c['start'],c['end']-c['start'])
        require(sha(body)==c['body_sha256'],'caller body pin')
        instructions={i.address:i for i in cs.disasm(body,c['start'])}
        ins=instructions[c['call']]
        require(ins.mnemonic=='call' and bytes(ins.bytes).hex()==c['call_hex'],'decoded call')
        require(ins.size==5 and c['call']+5+struct.unpack('<i',bytes(ins.bytes)[1:])[0]==start,'caller destination')
    controls=[]
    def reject(label,fn):
        try: fn()
        except (ValueError,KeyError): controls.append(label)
        else: raise ValueError('accepted corruption: '+label)
    version=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip()
    require(version=='rustc 1.95.0 (59807616e 2026-04-14)','compiler pin')
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=PACKET) as d:
        d=Path(d); obj=d/'drop.o'
        flags=['rustc','+1.95.0','--edition=2021','-C','opt-level=3','-C','overflow-checks=yes']
        subprocess.run(flags+['--crate-name','bridge_cleanup','--crate-type=lib','--emit=obj',str(PACKET/'drop.rs'),'-o',str(obj)],check=True)
        compiled=ELFFile(io.BytesIO(obj.read_bytes()))
        source=compiled.get_section_by_name('.text.request_drop').data()
        sr=relocations(compiled,'.text.request_drop')
        require([(r['offset'],r['kind'],r['addend']) for r in sr]==[(6,2,-4),(41,9,-4),(50,4,-4),(59,4,-4)],'compiler relocation schema')
        require(sr[0]['symbol']=='.rodata.request_drop' and sr[1]['symbol']=='_rjem_sdallocx','data and allocator symbols')
        require(sr[2]['symbol']==sr[3]['symbol'] and 'nested_drop' in sr[2]['symbol'],'nested helper symbol')
        binds={sr[0]['symbol']:x['table_address'],sr[1]['symbol']:x['got_slot'],sr[2]['symbol']:x['nested_target']}
        linked=place(source,sr,start,binds)
        require(len(source)==63 and linked==target,'complete compiled body comparison')
        jt=compiled.get_section_by_name('.rodata.request_drop').data();jr=relocations(compiled,'.rodata.request_drop')
        require(len(jt)==32 and [(r['offset'],r['kind'],r['addend'],r['symbol']) for r in jr]==[(i*4,2,off+i*4,'.text.request_drop') for i,off in enumerate(paths)],'compiler jump-table relocations')
        linked_table=place(jt,jr,x['table_address'],{'.text.request_drop':start})
        require(linked_table==table,'complete table comparison')
        for label,b,expected in [('body',target,linked),('table',table,linked_table)]:
            for i in range(len(b)):
                changed=bytearray(b);changed[i]^=1
                reject(f'{label} byte {i}',lambda c=changed,w=expected:require(c==w,'byte corruption'))
            reject(label+' truncated',lambda b=b,w=expected:require(b[:-1]==w,'truncation'))
            reject(label+' extended',lambda b=b,w=expected:require(b+b'\0'==w,'extension'))
        for label,b,rows,base,bindings,want in [('body',source,sr,start,binds,target),('table',jt,jr,x['table_address'],{'.text.request_drop':start},table)]:
            for i in range(len(rows)):
                reject(f'{label} omitted relocation {i}',lambda i=i,b=b,r=rows,ba=base,bi=bindings,w=want:require(place(b,r[:i]+r[i+1:],ba,bi)==w,'omitted relocation'))
                changed=[dict(r) for r in rows];changed[i]['addend']+=1
                reject(f'{label} shifted relocation {i}',lambda b=b,r=changed,ba=base,bi=bindings,w=want:require(place(b,r,ba,bi)==w,'shifted relocation'))
        for key in binds:
            changed=dict(binds);changed[key]+=1
            reject('wrong binding '+key,lambda c=changed:require(place(source,sr,start,c)==target,'wrong binding'))
        reject('wrong FDE end',lambda:require(fdes.get(start)==end+1,'FDE mismatch'))
        reject('interior FDE start',lambda:require(fdes.get(start+1)==end,'FDE mismatch'))
        reject('wrong GOT target',lambda:require(rel[x['got_slot']]==x['got_target']+1,'GOT mismatch'))
        reject('missing GOT slot',lambda:require({}[x['got_slot']]==x['got_target'],'GOT missing'))
        test=d/'test'
        subprocess.run(flags+[str(PACKET/'tests.rs'),'-o',str(test)],check=True)
        test_log=subprocess.check_output([str(test)],text=True).strip()
        result={'target_sha256':x['target_sha256'],'compiler':version,'start':hex(start),'end':hex(end),
          'source_body_hex':source.hex(),'target_body_hex':target.hex(),'placed_body_hex':linked.hex(),
          'source_body_sha256':sha(source),'raw_equal_bytes':sum(a==b for a,b in zip(source,target)),
          'complete_body_bytes':len(target),'relocation_fields':sr,'placed_equal_bytes':len(target),
          'table_bytes':32,'table_relocations':jr,'table_targets_relative_to_body':paths,
          'placed_table_hex':linked_table.hex(),'negative_controls_rejected':len(controls),'controls':controls,
          'tests':test_log,'new_registered_windows':0,'full_scope_gate_changes':0}
        saved=PACKET/'results.json'
        if saved.exists(): require(json.loads(saved.read_text(encoding="utf-8"))==result,'saved results drift')
        print(json.dumps(result,indent=2))

if __name__=='__main__':main()
