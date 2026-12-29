#!/usr/bin/env python3
"""Static target inspection and execution of independently authored Rust only."""
import hashlib, io, json, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone as cs
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import elf_index, fde_extents
if not __debug__: raise RuntimeError('assertions required')
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE,END,TABLE,RESERVE=0x245a590,0x245a938,0x5ed144,0x231e050
sha=lambda b:hashlib.sha256(b).hexdigest()
md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64);md.detail=True

def cfg(body,base,table):
    ins={i.address:i for i in md.disasm(body,base)}
    assert sum(i.size for i in ins.values())==len(body)
    assert all(i.address+i.size==j.address for i,j in zip(list(ins.values()),list(ins.values())[1:]))
    pending=[base];seen=set();calls=[];edges=[]
    while pending:
        a=pending.pop()
        if a in seen:continue
        assert a in ins,hex(a)
        seen.add(a);i=ins[a];nexts=[]
        if i.group(cs.CS_GRP_JUMP):
            nexts=([i.operands[0].imm] if i.operands[0].type==cs.CS_OP_IMM else table)
        if i.mnemonic=='call':
            assert i.operands[0].type==cs.CS_OP_IMM
            calls.append([a,i.operands[0].imm])
        if i.mnemonic not in ('jmp','ret'):nexts=nexts+[a+i.size]
        for n in nexts:assert n in ins,(hex(a),hex(n))
        edges.extend([a,n] for n in nexts);pending.extend(nexts)
    assert seen==set(ins) and any(i.mnemonic=='ret' for i in ins.values())
    return ins,sorted(calls),sorted(edges)

def inspect():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(data)==SHA
    secs=elf_index.sections(data)
    def read(a,n,execute=False):
        matches=[s for s in secs if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'] and (not execute or s['flags']&4)]
        assert len(matches)==1
        s=matches[0];o=s['offset']+a-s['address'];return data[o:o+n]
    _,fdes=fde_extents.eh_frame_records(data,secs)
    ext={f['start']:f['end'] for f in fdes}
    assert ext[BASE]==END and ext[RESERVE]==RESERVE+142
    body=read(BASE,END-BASE,True);tab=read(TABLE,16)
    targets=[TABLE+x for x in struct.unpack('<4i',tab)]
    assert targets==[0x245a600,0x245a6d1,0x245a64b,0x245a68c]
    ins,calls,edges=cfg(body,BASE,targets)
    assert len(calls)==10 and {d for _,d in calls}=={RESERVE}
    witnesses=[]
    for caller,site in [(0x2407d40,0x2407f92),(0x241d410,0x241d626),(0x2459ba0,0x2459c48)]:
        assert caller in ext and caller<=site<ext[caller]
        b=read(site,5,True);dest=site+5+struct.unpack('<i',b[1:])[0]
        assert b[0]==0xe8 and dest==(RESERVE if caller==0x2459ba0 else BASE)
        witnesses.append(dict(start=hex(caller),end=hex(ext[caller]),site=hex(site),raw=b.hex(),destination=hex(dest),body_sha256=sha(read(caller,ext[caller]-caller,True))))
    # Keep compact immediates, branches, table references and call operands, not a dump.
    selected=[i for i in ins.values() if i.mnemonic in ('call','cmp','ret') or (i.mnemonic in ('mov','movabs') and any(o.type==cs.CS_OP_IMM for o in i.operands)) or i.mnemonic=='lea']
    anchors=[dict(va=hex(i.address),raw=i.bytes.hex(),instruction=i.mnemonic+' '+i.op_str) for i in selected]
    facts=dict(artifact_sha256=SHA,start=hex(BASE),end=hex(END),body_sha256=sha(body),table_va=hex(TABLE),table_raw=tab.hex(),table_targets=list(map(hex,targets)),instructions=len(ins),reachable=len(ins),calls=calls,edges=edges,anchors=anchors,witnesses=witnesses,reserve_sha256=sha(read(RESERVE,142,True)))
    return body,tab,facts

def compile_object(tmp):
    subprocess.run(['rustc','+1.95.0','--edition=2021','-O','--crate-type=lib','--emit=obj','-Ccodegen-units=16','-Crelocation-model=pic',str(P/'candidate.rs'),'--out-dir',str(tmp)],check=True)
    for obj in tmp.glob('*.o'):
        e=ELFFile(io.BytesIO(obj.read_bytes()));s=e.get_section_by_name('.text.category')
        if s is None:continue
        raw=s.data();linked=bytearray(raw);rel=e.get_section_by_name('.rela.text.category');syms=e.get_section(rel['sh_link']);rels=[]
        for r in rel.iter_relocations():
            sym=syms.get_symbol(r['r_info_sym']);pos=r['r_offset'];kind=r['r_info_type'];add=r['r_addend']
            if kind==4:
                assert 'RawVecInner' in sym.name and 'do_reserve_and_handle' in sym.name
                assert raw[pos-1:pos+4]==b'\xe8\0\0\0\0';dest=RESERVE;role='reserve'
            else:
                assert kind==2 and e.get_section(sym['st_shndx']).name=='.rodata.category'
                dest=TABLE;role='table'
            assert add==-4
            struct.pack_into('<i',linked,pos,dest+add-(BASE+pos))
            rels.append(dict(offset=pos,type=kind,addend=add,role=role,destination=hex(dest)))
        t=e.get_section_by_name('.rodata.category');tr=e.get_section_by_name('.rela.rodata.category');tsy=e.get_section(tr['sh_link']);table=bytearray(t.data());entries=[]
        for r in tr.iter_relocations():
            sym=tsy.get_symbol(r['r_info_sym']);assert r['r_info_type']==2 and e.get_section(sym['st_shndx']).name=='.text.category'
            pos=r['r_offset'];add=r['r_addend'];dest=BASE+sym['st_value']+add-pos
            struct.pack_into('<i',table,pos,BASE+sym['st_value']+add-(TABLE+pos));entries.append(dest)
        assert len(table)==16 and len(entries)==4
        ins,calls,edges=cfg(bytes(linked),BASE,entries)
        assert len(calls)==7 and {d for _,d in calls}=={RESERVE}
        return raw,bytes(linked),bytes(table),dict(length=len(raw),raw_sha256=sha(raw),placed_sha256=sha(linked),table_sha256=sha(table),relocations=rels,table_targets=list(map(hex,entries)),instructions=len(ins),edges=edges)
    raise AssertionError('missing category object')

def expected():
    result=bytearray();names=[b'accelerated',b'constitutional',b'ecosystem',b'electoral']
    for mode in range(256):
        for tag,name in enumerate(names):
            for prefix in (0,1,7,31):
                for spare in range(33):
                    out=b'\x55'*prefix+(b'\xa8category' if mode else b'')+bytes([0xa0+len(name)])+name
                    result+=bytes([mode,tag,prefix,spare])+struct.pack('<3QH',0x8000000000000004,0xfedcba9876543210,0x55aa55aa55aa55aa,len(out))+out
    return bytes(result)

def behavior(tmp,opt,source=None):
    if source is not None:(tmp/'candidate.rs').write_text(source, encoding="utf-8")
    else:shutil.copyfile(P/'candidate.rs',tmp/'candidate.rs')
    shutil.copyfile(P/'driver.rs',tmp/'driver.rs')
    subprocess.run(['rustc','+1.95.0','--edition=2021','-Copt-level='+str(opt),'-Coverflow-checks=yes',str(tmp/'driver.rs'),'-o',str(tmp/'probe')],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    return subprocess.check_output([str(tmp/'probe')])

def main():
    inputs=json.loads((P/'inputs.json').read_text(encoding="utf-8"))
    for path,digest in inputs['files'].items():assert sha((ROOT/path).read_bytes())==digest,path
    body,tab,facts=inspect()
    write='--write' in sys.argv
    if write:(P/'observations.json').write_text(json.dumps(facts,indent=2)+'\n', encoding="utf-8")
    else:assert facts==json.loads((P/'observations.json').read_text(encoding="utf-8"))
    oracle=expected();source=(P/'candidate.rs').read_text(encoding="utf-8");mutations=[('mode','writer.mode != 0','writer.mode == 1'),('status','0x8000000000000004','0x8000000000000000'),('stale','status[0] =','status[1] ='),('marker','0xa0 |','0x80 |'),('category','b"ecosystem"','b"electoral"'),('key','b"category"','b"categorx"')]
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='category-',dir=ROOT/'work') as d:
        tmp=Path(d);objects=[]
        for index in range(2):
            dest=tmp/str(index);dest.mkdir();objects.append(compile_object(dest))
        assert objects[0]==objects[1]
        raw,linked,ctable,info=objects[0]
        comparison=dict(compiler=subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip(),target_length=len(body),candidate=info,raw_equal=linked==body,table_equal=ctable==tab,comparison='complete bodies and table; no masks; differing extents preclude a matched-window claim',two_build_section_equality=True)
        assert len(body)==936 and len(raw)==724 and linked!=body and ctable!=tab
        if write:
            (P/'comparison.json').write_text(json.dumps(comparison,indent=2)+'\n', encoding="utf-8")
            (P/'candidate-code.hex').write_text(raw.hex()+'\n', encoding="utf-8")
        else:
            assert comparison==json.loads((P/'comparison.json').read_text(encoding="utf-8"))
            assert raw.hex()==(P/'candidate-code.hex').read_text(encoding="utf-8").strip()
        for opt in (0,3):
            dest=tmp/('run'+str(opt));dest.mkdir();assert behavior(dest,opt)==oracle
            print('behavior opt',opt,'135168 rows',len(oracle),'bytes sha256',sha(oracle))
        for label,old,new in mutations:
            assert source.count(old)==1
            dest=tmp/label;dest.mkdir();assert behavior(dest,3,source.replace(old,new))!=oracle
        # Corruptions exercise the same exact-body/table guard used by observations.
        rejected=0
        for pos in range(len(body)):
            b=bytearray(body);b[pos]^=1;assert sha(b)!=facts['body_sha256'];rejected+=1
        for pos in range(len(tab)):
            b=bytearray(tab);b[pos]^=1;assert b.hex()!=facts['table_raw'];rejected+=1
        for bad in (body[:-1],body+b'\x90'):
            assert len(bad)!=END-BASE and sha(bad)!=facts['body_sha256']
        # CFG guard rejects an out-of-function jump-table destination.
        try:cfg(body,BASE,[END]+[int(x,16) for x in facts['table_targets'][1:]])
        except AssertionError:pass
        else:raise AssertionError('CFG accepted bad table')
        print('controls: 6 rebuilt Rust mutants; 952 byte-integrity corruptions; 2 extent errors; 1 invalid CFG destination rejected')
        print('native CFG',facts['instructions'],'instructions; 10 reserve calls; 4 table destinations')
        print('compiler:',len(raw),'bytes, 7 reserve calls; target:',len(body),'bytes, 10 calls; raw/table equality FALSE')
        print('two fresh compiler section builds equal; capstone',cs.__version__)
if __name__=='__main__':main()
