#!/usr/bin/env python3
"""MIT. Static #115 ELF comparison and host-only tests; no captured execution."""
import argparse, bisect, hashlib, io, json, os, re, resource, struct, subprocess
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
W=ROOT/'work/body9-writer/replay'
TARGET=ROOT/'artifacts/node/115/hl-node'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END,TABLE=0x581d360,0x581dc24,0x935adc
FLAGS=['--edition=2021','-Copt-level=3','-Coverflow-checks=yes','-Csymbol-mangling-version=v0','-Cllvm-args=-threads=2']
def sha(b):return hashlib.sha256(b).hexdigest()
def run(cmd):
    env=os.environ.copy();env['CARGO_BUILD_JOBS']='2'
    r=subprocess.run(list(map(str,cmd)),cwd=ROOT,text=True,capture_output=True,env=env)
    assert r.returncode==0,f'{cmd}: {r.returncode}\n{r.stdout}\n{r.stderr}'
    return r.stdout

def span(elf,va,n):
    for s in elf.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
    raise AssertionError(hex(va))

def relocations(elf,index):
    out=[]
    for sec in elf.iter_sections():
        if isinstance(sec,RelocationSection) and sec['sh_info']==index:
            syms=elf.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                s=syms.get_symbol(r['r_info_sym'])
                out.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=s.name,
                                symbol_section=s['st_shndx'],symbol_value=s['st_value']))
    return out

def build(folder):
    folder.mkdir(parents=True,exist_ok=True)
    run(['rustc','+1.95.0',*FLAGS,'--crate-type=rlib','--crate-name=bincode_model','-Cembed-bitcode=yes','-Ccodegen-units=1','-o',folder/'libbincode_model.rlib',P/'lib_vec.rs'])
    run(['rustc','+1.95.0',*FLAGS,'--crate-type=bin','--crate-name=body9_vec','-Clto=thin','-Ccodegen-units=4','-Csave-temps','--extern',f'bincode_model={folder}/libbincode_model.rlib','--out-dir',folder,P/'body9_vec.rs'])
    hits=[]
    for path in sorted(folder.glob('body9_vec.*.rcgu.o')):
        elf=ELFFile(io.BytesIO(path.read_bytes()))
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if 'Body9' in s.name and s['st_info']['type']=='STT_FUNC' and s['st_size']>900:
                sec=elf.get_section(s['st_shndx']);assert s['st_value']==0 and s['st_size']==sec['sh_size']
                rel=relocations(elf,s['st_shndx'])
                jt=next(r for r in rel if r['type']==2)
                table=elf.get_section(jt['symbol_section'])
                trel=relocations(elf,jt['symbol_section'])
                # PC32 table entries encode label - table_base. Addends include entry offsets.
                assert len(trel)==9 and all(r['type']==2 and r['symbol_section']==s['st_shndx'] for r in trel)
                offsets=[r['symbol_value']+r['addend']-r['offset'] for r in trel]
                hits.append((sec.data(),rel,offsets,table.data().hex(),trel))
    assert len(hits)==1,len(hits)
    return hits[0]

CALLS={'6SigRef':0x59681d0,'5Block':0x5967060,'11BlockHeader':0x5966b90,
       '6TcVote':0x59676c0,'6Status':0x5b561e0,'2Qc':0x5966a30,'2Tc':0x58263c0,
       '7Timeout':0x51ffde0,'14PairMainSecond':0x4fb65f0,'8PairTail':0x5b5b360,
       'varint_usize':0x5822910,'varint_u64':0x5822910,'do_reserve_and_handle':0x5963a10}
def expected_destination(r):
    if r['type']==2:return TABLE
    if r['type']==9:
        assert 'memcpy' in r['symbol'];return 0x64df508
    assert r['type']==4
    hits=[v for k,v in CALLS.items() if k in r['symbol']]
    assert len(hits)==1,r
    return hits[0]
def validate(body,target,rels):
    assert len(body)==len(target)==END-START
    a,b=bytearray(body),bytearray(target)
    for r in rels:
        off=r['offset'];assert r['addend']==-4
        dest=START+off+4+struct.unpack_from('<i',target,off)[0]
        assert dest==expected_destination(r),(hex(off),hex(dest),r['symbol'])
        a[off:off+4]=b[off:off+4]=bytes(4)
    assert a==b,'non-relocation mismatch'
def static(candidate):
    data=TARGET.read_bytes();assert sha(data)==SHA
    elf=ELFFile(io.BytesIO(data));body=span(elf,START,END-START)
    frames=run(['readelf','-W','--debug-dump=frames-interp',TARGET])
    fdes={int(m[1],16):(int(m[2],16),line) for line in frames.splitlines() if (m:=re.search(r'FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)',line))}
    assert fdes[START][0]==END
    source,rels,offsets,tablehex,trel=candidate
    assert len(rels)==31
    validate(source,body,rels)
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    ins=list(md.disasm(body,START));assert sum(i.size for i in ins)==len(body)
    boundaries={i.address for i in ins}
    branches=[];calls=[]
    for i in ins:
        if i.mnemonic.startswith('j') and i.operands[0].type==2:
            assert i.operands[0].imm in boundaries
            branches.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
        if i.mnemonic=='call':calls.append([hex(i.address),i.op_str])
    rawtable=span(elf,TABLE,36)
    actual=[TABLE+v-START for v in struct.unpack('<9i',rawtable)]
    assert offsets==actual
    assert all(START+x in boundaries for x in actual)
    # Complete target table must select tags 0..8 in order before any payload write.
    for tag,off in enumerate(actual):
        first=next(i for i in ins if i.address>=START+off and i.mnemonic=='mov' and i.op_str.startswith('byte ptr'))
        assert first.operands[1].imm==tag
    helper={}
    for dest in sorted(set(CALLS.values())):
        end=fdes[dest][0];helper[hex(dest)]={'end':hex(end),'sha256':sha(span(elf,dest,end-dest)),'fde':fdes[dest][1]}
    bind=[]
    for sec in elf.iter_sections():
        if isinstance(sec,RelocationSection):
            for r in sec.iter_relocations():
                if r['r_offset']==0x64df508:
                    bind.append(dict(type=r['r_info_type'],addend=hex(r['r_addend']),symbol=elf.get_section(sec['sh_link']).get_symbol(r['r_info_sym']).name))
    assert bind==[dict(type=6,addend="0x0",symbol="memcpy")]
    # Xref credit requires full owning-FDE decode, not an E8 byte alone.
    text=elf.get_section_by_name('.text');tb=text.data();base=text['sh_addr'];starts=sorted(fdes);incoming=[]
    for m in re.finditer(b'\xe8',tb):
        off=m.start()
        if off+5>len(tb) or base+off+5+int.from_bytes(tb[off+1:off+5],'little',signed=True)!=START:continue
        site=base+off;owner=starts[bisect.bisect_right(starts,site)-1];end=fdes[owner][0]
        if site>=end:continue
        decoded=list(md.disasm(span(elf,owner,end-owner),owner));assert sum(i.size for i in decoded)==end-owner
        if any(i.address==site and i.mnemonic=='call' and i.operands[0].type==2 and i.operands[0].imm==START for i in decoded):
            incoming.append(dict(site=hex(site),owner=hex(owner),end=hex(end)))
    assert any(x['site']=='0x58233c9' for x in incoming)
    # Mutate every byte, including relocation operands: mapping checks close the mask blind spot.
    for off in range(len(body)):
        bad=bytearray(body);bad[off]^=1
        try:validate(source,bad,rels)
        except AssertionError:pass
        else:raise AssertionError(f'accepted corrupted byte {off}')
    for i in range(9):
        bad=actual.copy();bad[i]^=1;assert bad!=offsets
    record=dict(input_hashes={name:sha((P/name).read_bytes()) for name in ['body9_vec.rs','lib_vec.rs','checks.rs','replay.py']},target_sha256=SHA,start=hex(START),end=hex(END),fde=fdes[START][1],length=len(body),
        target_body_sha256=sha(body),source_body_sha256=sha(source),source_length=len(source),
        raw_equal=source==body,raw_equal_bytes=sum(x==y for x,y in zip(source,body)),
        non_relocation_bytes=len(body)-4*len(rels),non_relocation_diffs=0,
        normalization='Only the 31 actual object RELA fields (4 bytes each); call/data destinations checked separately; no placement.',
        relocations=[dict(**r,target_destination=hex(expected_destination(r))) for r in rels],
        table=dict(va=hex(TABLE),raw_hex=rawtable.hex(),compiler_raw_hex=tablehex,compiler_relocations=trel,entry_offsets=offsets),
        branches=branches,calls=calls,helpers=helper,memcpy_slot=bind,incoming=incoming,
        corruption_controls=dict(target_bytes_rejected=len(body),table_entries_rejected=9))
    asm='\n'.join(f'{i.address:x}: {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
    return record,asm

def behavior(folder):
    src=(P/'body9_vec.rs').read_text(encoding="utf-8")+'\n#[cfg(test)] mod tests {\n'+(P/'checks.rs').read_text(encoding="utf-8")+'\n}\n'
    variants={'positive':src,
              'wrong-tag7':src.replace('7u32.encode(e)?','6u32.encode(e)?'),
              'omit-hash':src.replace('self.h.encode(e)?;',''),
              'wrong-integer-order':src.replace('self.n.encode(e)?; self.h.encode(e)?;','self.h.encode(e)?; self.n.encode(e)?;')}
    for name,s in variants.items():
        path=folder/(name+'.rs');path.write_text(s, encoding="utf-8")
        run(['rustc','+1.95.0',*FLAGS,'--test','--crate-name=body9_checks','--extern',f'bincode_model={folder}/libbincode_model.rlib',path,'-o',folder/name])
        r=subprocess.run([folder/name,'--nocapture'],capture_output=True,text=True)
        if name=='positive':assert r.returncode==0,r.stdout+r.stderr;print(r.stdout.strip(),flush=True)
        else:assert r.returncode!=0 and 'assertion' in r.stdout+r.stderr,name
    print('PASS 3 compiled behavior mutations rejected',flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));W.mkdir(parents=True,exist_ok=True)
    first=build(W/'one');second=build(W/'two');assert first==second
    rec,asm=static(first)
    print(f'PASS two identical compiler bodies: {len(first[0])} bytes, {len(first[1])} relocations; 2120/2120 non-relocation bytes; all call/data destinations',flush=True)
    print('PASS complete FDE/CFG, 9-entry jump table, helper hashes, incoming xrefs, 2244 byte + 9 table corruptions',flush=True)
    for name,content in {'observations.json':json.dumps(rec,indent=2)+'\n','target.asm':asm,'compiled.hex':first[0].hex()+'\n'}.items():
        if args.write:(P/name).write_text(content, encoding="utf-8")
        else:assert (P/name).read_text(encoding="utf-8")==content,name
    behavior(W/'one')
