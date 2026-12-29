#!/usr/bin/env python3
"""Offline #115 complete no-voter adapter comparison. No captured code execution."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
EXPECT = json.loads((PACKET / 'expectations.json').read_text(encoding="utf-8"))

def require(ok, message):
    if not ok:
        raise ValueError(message)

def digest(b):
    return hashlib.sha256(b).hexdigest()

def read(elf, address, size):
    require(size >= 0, 'negative extent')
    for sec in elf.iter_sections():
        if sec['sh_type'] != 'SHT_NOBITS' and sec['sh_addr'] <= address and address + size <= sec['sh_addr'] + sec['sh_size']:
            return sec.data()[address-sec['sh_addr']:address-sec['sh_addr']+size]
    raise ValueError('unmapped extent')

def place(body, relocs, start, literal, got):
    require(len(body) == 19, 'complete source extent')
    require([(r['offset'], r['type'], r['addend'], r['role']) for r in relocs] == [(4,2,-4,'literal'), (15,9,-4,'callee_got')], 'exact compiler relocations')
    out = bytearray(body)
    for r in relocs:
        target = literal if r['role'] == 'literal' else got
        struct.pack_into('<i', out, r['offset'], target + r['addend'] - (start + r['offset']))
    return bytes(out)

def compare(body, relocs, target, start, literal, got, text, relocation):
    require(text == b'attempted to instantiate uninhabited type `l1::hard_quorum_policy::NoVoter`', 'exact diagnostic')
    require(relocation == (got, 8, EXPECT['callee']), 'actual target GOT relocation')
    require(len(target) == 19, 'complete target extent')
    require(place(body,relocs,start,literal,got) == target, 'placed complete body differs')

def edge(caller, caller_va, destination):
    require(len(caller)==276, 'caller extent')
    require(caller[254]==0xe8, 'caller call opcode')
    require(caller_va+259+struct.unpack_from('<i',caller,255)[0]==destination, 'caller rel32 destination')

def build(directory):
    out = directory / 'adapter.o'
    subprocess.run(['rustc','+1.95.0','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3',str(PACKET/'adapter.rs'),'-o',str(out)],check=True)
    elf = ELFFile(io.BytesIO(out.read_bytes()))
    symtab = elf.get_section_by_name('.symtab')
    sym, = [s for s in symtab.iter_symbols() if s.name == 'no_voter_failure']
    sec = elf.get_section(sym['st_shndx'])
    body = sec.data()
    require(sym['st_size'] == len(body) == 19 and sym['st_value'] == 0,'full compiler function')
    fdes = [f for f in elf.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)]
    require(len(fdes)==1 and fdes[0]['address_range']==19, 'source FDE')
    rs = elf.get_section_by_name('.rela'+sec.name)
    relocs=[]
    for r in rs.iter_relocations():
        s=symtab.get_symbol(r['r_info_sym'])
        if r['r_offset']==4:
            literal=elf.get_section(s['st_shndx']).data()
            role='literal'
        else:
            require(s.name=='uninhabited_failure' and s['st_shndx']=='SHN_UNDEF','opaque imported callee')
            role='callee_got'
        relocs.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],role=role))
    return body, relocs, literal

def rejected(fn):
    try:
        fn()
    except (ValueError,struct.error):
        return
    raise RuntimeError('corruption was accepted')

def main():
    for path, expected in EXPECT['input_pins'].items():
        require(digest((ROOT/path).read_bytes())==expected,'input pin '+path)
    target=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(target)==EXPECT['target_sha256'],'full #115 digest')
    sys.path.insert(0,str(ROOT/'tools'))
    from fde_extents import eh_frame_records
    _, fdes = eh_frame_records(target)
    elf=ELFFile(io.BytesIO(target))
    version=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip()
    require(version=='rustc 1.95.0 (59807616e 2026-04-14)','compiler pin')
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=PACKET) as tmp:
        a=Path(tmp)/'a'; b=Path(tmp)/'b';a.mkdir();b.mkdir()
        one=build(a);two=build(b)
    require(one==two,'two independent builds')
    body, relocs, literal=one
    got=EXPECT['got']
    entries=[r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==got]
    require(len(entries)==1,'unique GOT relocation')
    r=entries[0]; relocation=(r['r_offset'],r['r_info_type'],r['r_addend'])
    records=json.loads((PACKET/'selected-records.json').read_text(encoding="utf-8"))
    require({r['start'] for r in records}=={0x238d3e0,0x5135b30,EXPECT['callee']},'focused record set')
    for rec in records:
        require(digest(read(elf,rec['start'],rec['end']-rec['start']))==rec['target_body_sha256'],'focused record body pin')
    results=[];controls=0
    for row in EXPECT['rows']:
        start=row['start']; fd=[f for f in fdes if f['start']==start]
        require(fd==[row['fde']] and fd[0]['end']-start==19,'target FDE extent')
        raw=read(elf,start,19)
        require(raw.hex()==row['body'],'raw input body')
        text=read(elf,row['literal'],raw[9])
        require(text.decode()==row['text'],'raw diagnostic input')
        caller=read(elf,row['caller'],276)
        require(caller.hex()==row['caller_body'],'caller raw expectation')
        edge(caller,row['caller'],start)
        for bad in [caller[:-1],caller+b'\0']:
            rejected(lambda:edge(bad,row['caller'],start));controls+=1
        for i in range(254,259):
            bad=bytearray(caller);bad[i]^=1
            rejected(lambda:edge(bad,row['caller'],start));controls+=1
        rejected(lambda:edge(caller,row['caller'],start+1));controls+=1
        if start==0x34affe0:
            rejected(lambda: compare(body,relocs,raw,start,row['literal'],got,text,relocation));controls+=1
            results.append(dict(start=hex(start),status='negative: distinct 71-byte diagnostic',text=text.decode(),raw=raw.hex()))
            continue
        require(text==literal,'compiler literal binding')
        def check(src=body, rs=relocs, dst=raw, lit=row['literal'], slot=got, txt=text, rel=relocation):
            compare(src,rs,dst,start,lit,slot,txt,rel)
        check()
        # Every target byte, including both relocation fields, is checked.
        for i in range(19):
            bad=bytearray(raw);bad[i]^=1
            rejected(lambda:check(dst=bytes(bad)));controls+=1
        for i in set(range(19))-set(range(4,8))-set(range(15,19)):
            bad=bytearray(body);bad[i]^=1
            rejected(lambda:check(src=bytes(bad)));controls+=1
        for bad in [raw[:-1],raw+b'\0']:
            rejected(lambda:check(dst=bad));controls+=1
        for bad in [body[:-1],body+b'\0']:
            rejected(lambda:check(src=bad));controls+=1
        for i in range(len(text)):
            bad=bytearray(text);bad[i]^=1
            rejected(lambda:check(txt=bytes(bad)));controls+=1
        for bad in [text[:-1],text+b'\0']:
            rejected(lambda:check(txt=bad));controls+=1
        for shift in [-1,1]:
            rejected(lambda:check(lit=row['literal']+shift));controls+=1
            rejected(lambda:check(slot=got+shift));controls+=1
        for bad in [(got,8,EXPECT['callee']+1),(got,1,EXPECT['callee']),(got+1,8,EXPECT['callee'])]:
            rejected(lambda:check(rel=bad));controls+=1
        for bad in [relocs[:-1],[dict(q,addend=q['addend']+1) for q in relocs]]:
            rejected(lambda:check(rs=bad));controls+=1
        results.append(dict(start=hex(start),length=19,raw_equal=sum(a==b for a,b in zip(body,raw)),placed_equal=19,raw_target=raw.hex(),raw_source=body.hex(),relocations=relocs,literal_va=hex(row['literal']),got_va=hex(got),callee_va=hex(EXPECT['callee']),caller=hex(row['caller']),fde=row['fde']))
    result=dict(target_sha256=EXPECT['target_sha256'],compiler=version,two_builds_equal=True,corruption_controls=controls,results=results)
    saved=PACKET/'results.json'
    if saved.exists():require(json.loads(saved.read_text(encoding="utf-8"))==result,'saved results reproduce')
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
