#!/usr/bin/env python3
"""MIT. Offline compiler comparison; never executes captured code."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP

P = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2edf980, 0x2edfa63
# ELF relocation referents, not replacement instruction bytes.
BINDINGS = [
 (23,9,'amount_text',0x64e5bd8),
 (74,4,'escape_text',0x2ecabd0),
 (119,9,'_rjem_sdallocx',0x64df4a0),
 (155,4,'reserve21do_reserve_and_handle',0x2ef3770),
 (185,4,'reserve21do_reserve_and_handle',0x2ef3770),
 (215,9,'_rjem_sdallocx',0x64df4a0),
 (223,4,'_Unwind_Resume',0x63f0a50),
]
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args): return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True)
def rejected(f):
    try: f()
    except (AssertionError, ValueError, struct.error): return
    raise AssertionError('negative control accepted')
def verify_extent(row):
    fd = bytes.fromhex(row['fde_record']['hex'])
    assert struct.unpack_from('<I',fd)[0]+4 == len(fd)
    assert row['fde']+8+struct.unpack_from('<i',fd,8)[0] == row['start']
    assert row['start']+struct.unpack_from('<I',fd,12)[0] == row['end']
    assert row['fde']+4-struct.unpack_from('<I',fd,4)[0] == row['cie']
    assert len(bytes.fromhex(row['body']['hex'])) == row['end']-row['start']
def cfg(body,start,end):
    md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
    ins=list(md.disasm(body,start)); assert ins and ins[-1].address+ins[-1].size==end
    assert sum(i.size for i in ins)==len(body)
    starts={i.address for i in ins}
    for i in ins:
        if i.group(CS_GRP_JUMP) and i.operands[0].type==2:
            dest=i.operands[0].imm
            if start <= dest < end: assert dest in starts
    return ins

def build(directory,source):
    directory.mkdir()
    run(['rustc','--edition=2021','--crate-name=candidate','--crate-type=lib','--emit=obj',
         '-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=16',
         '--out-dir',str(directory),str(source)])
    found=[]
    for obj in directory.glob('*.o'):
        with obj.open('rb') as f:
            e=ELFFile(f); sec=e.get_section_by_name('.text.quoted_amount')
            if sec is None: continue
            body=sec.data(); syms=e.get_section_by_name('.symtab')
            symbol=syms.get_symbol_by_name('quoted_amount')[0]
            assert symbol['st_value']==0 and symbol['st_size']==len(body)
            rel=e.get_section_by_name('.rela.text.quoted_amount')
            records=[]
            for r in rel.iter_relocations():
                sym=syms.get_symbol(r['r_info_sym']); name=sym.name
                if not name and isinstance(sym['st_shndx'],int): name=e.get_section(sym['st_shndx']).name
                records.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=name))
            found.append((body,records))
    assert len(found)==1
    return found[0]

def place(body,records):
    assert len(body)==END-START and len(records)==len(BINDINGS)
    linked=bytearray(body)
    for r,(offset,kind,name,dest) in zip(records,BINDINGS):
        assert (r['offset'],r['type'],r['addend'])==(offset,kind,-4)
        assert name in r['symbol']
        assert body[offset:offset+4]==bytes(4)
        struct.pack_into('<i',linked,offset,dest-4-(START+offset))
    return bytes(linked)

def main():
    manifest=P/'MANIFEST.sha256'
    if manifest.exists():
        for line in manifest.read_text(encoding="utf-8").splitlines():
            digest,name=line.split(maxsplit=1)
            assert sha((P/name.removeprefix('*')).read_bytes())==digest,name
    record=json.loads((P/'target.json').read_text(encoding="utf-8"))
    assert record['target_sha256']==SHA and record['seed_record']['binary_sha256']==SHA
    live=Path('artifacts/node/115/hl-node')
    data=live.read_bytes() if live.exists() else None
    if data is not None: assert sha(data)==SHA
    for row in record['functions']:
        verify_extent(row)
        for name in ['body','fde_record','cie_record']:
            r=row[name]; b=bytes.fromhex(r['hex']); assert sha(b)==r['sha256']
            if data is not None: assert data[r['offset']:r['offset']+len(b)]==b
        cfg(bytes.fromhex(row['body']['hex']),row['start'],row['end'])
    target=bytes.fromhex(record['functions'][0]['body']['hex'])
    assert (record['functions'][0]['start'],record['functions'][0]['end'])==(START,END)
    slots={r['slot']:r['addend'] for r in record['got']}
    assert slots=={0x64e5bd8:0x44a61d0,0x64df4a0:0x635de30}
    if data is not None:
        with live.open('rb') as f:
            e=ELFFile(f)
            actual={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] in slots and r['r_info_type']==8}
            assert actual==slots
    for h in json.loads((P/'helper-records.json').read_text(encoding="utf-8")):
        w=h['record']; b=bytes.fromhex(h['compiler_excerpt_hex'])
        assert sha(b)==w['target_body_sha256']==w['source']['body_sha256']
        assert len(b)==w['end']-w['start']==w['source']['length']
        if data is not None: assert data[h['target_offset']:h['target_offset']+len(b)]==b
    plt=record['unwind_plt']; b=bytes.fromhex(plt['hex'])
    assert plt['va']==0x63f0a50 and b[:2]==b'\xff\x25'
    assert plt['va']+6+struct.unpack_from('<i',b,2)[0]==plt['got']==0x64ee178
    assert plt['relocation']=={'type':7,'symbol':'_Unwind_Resume','addend':0}
    if data is not None:
        assert data[plt['offset']:plt['offset']+len(b)]==b
        with live.open('rb') as f:
            elf=ELFFile(f)
            matches=[]
            for section in elf.iter_sections():
                if section['sh_type']!='SHT_RELA': continue
                syms=elf.get_section(section['sh_link'])
                for r in section.iter_relocations():
                    if r['r_offset']==plt['got']:
                        matches.append((r['r_info_type'],syms.get_symbol(r['r_info_sym']).name,r['r_addend']))
            assert matches==[(7,'_Unwind_Resume',0)]
    # Confirm both recorded consumers transfer to the complete wrapper.
    for row in record['functions'][1:]:
        ins=cfg(bytes.fromhex(row['body']['hex']),row['start'],row['end'])
        assert any(i.mnemonic in ('call','jmp') and i.operands[0].type==2 and i.operands[0].imm==START for i in ins)
    version=run(['rustc','--version']).strip(); assert version=='rustc 1.95.0 (59807616e 2026-04-14)'
    # Repository-local output when run at root; isolated replays write only beside themselves.
    root=Path('work/w42-wrapper') if Path('artifacts').is_dir() else P/'work'
    root.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        tmp=Path(tmp).resolve()
        body,rels=build(tmp/'obj',P/'candidate.rs')
        linked=place(body,rels); assert linked==target
        controls=0
        for k in range(len(body)):
            m=bytearray(body);m[k]^=1
            rejected(lambda: equal(place(bytes(m),rels),target)); controls+=1
        for k in range(len(rels)):
            for field,value in [('offset',rels[k]['offset']+1),('type',1),('symbol','wrong_helper')]:
                m=[dict(r) for r in rels];m[k][field]=value
                rejected(lambda: place(body,m));controls+=1
        for key in ['start','end']:
            for delta in [-1,1]:
                row=dict(record['functions'][0]);row[key]+=delta
                rejected(lambda: verify_extent(row));controls+=1
        # Compile and execute only own test code with the system allocator and a controlled formatter.
        test=tmp/'tests'
        run(['rustc','--edition=2021','--test','-C','opt-level=3',str(P/'candidate.rs'),'-o',str(test)])
        output=run([str(test)]); assert '2 passed' in output
        # Source mutations must fail actual behavioral assertions; neither control is disabled.
        for name,old,new in [('quote',".write(b'\"')",".write(b'!')"),('return','    0\n}','    1\n}')]:
            source=(P/'candidate.rs').read_text(encoding="utf-8"); assert old in source
            m=tmp/(name+'.rs');m.write_text(source.replace(old,new), encoding="utf-8")
            exe=tmp/(name+'-tests')
            run(['rustc','--edition=2021','--test','-C','opt-level=3',str(m),'-o',str(exe)])
            result=subprocess.run([str(exe)],capture_output=True,text=True)
            assert result.returncode==101;controls+=1
        result=dict(target_sha256=SHA,compiler=version,extent=[START,END],raw_equal_bytes=len(target),
          unlinked_sha256=sha(body),linked_sha256=sha(linked),relocations=rels,controls=controls,
          fixture_cases=2160,helper_identity=False,full_identity=False)
        if (P/'comparison.json').exists():
            assert result==json.loads((P/'comparison.json').read_text(encoding="utf-8"))
        print(json.dumps(result,indent=2))
        print('live target authenticated' if data is not None else 'isolated sealed-excerpt replay; full target unavailable')
def equal(a,b): assert a==b
if __name__=='__main__':main()
