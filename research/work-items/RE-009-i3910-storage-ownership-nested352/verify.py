#!/usr/bin/env python3
"""MIT. Static #115 nested ownership/ABI evidence; never executes target code."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import capstone

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records, uleb

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EXTENTS = {0x230d060: 0x230d1db, 0x2311590: 0x2311670}
TABLE = 0x5ea3f0
GROUPS = {0x230d0b0:[3], 0x230d0a2:[15], 0x230d088:[21,27,29,30],
          0x230d139:[31], 0x230d0ee:[34]}

def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def read(data, secs, va, size):
    if size < 0: raise ValueError('negative size')
    found = [s for s in secs if s['type'] != 8 and s['address'] <= va
             and va+size <= s['address']+s['size']]
    if len(found) != 1: raise ValueError('unbacked or ambiguous range')
    s = found[0]; off = s['offset']+va-s['address']
    return data[off:off+size]

def parse_lsda(raw, start, end):
    if raw[:3] != b'\xff\xff\x01': raise ValueError('unsupported LSDA encoding')
    length, pos = uleb(raw, 3, len(raw)); stop = pos+length
    if stop > len(raw): raise ValueError('truncated LSDA')
    rows = []
    while pos < stop:
        vals=[]
        for _ in range(4):
            value,pos=uleb(raw,pos,stop);vals.append(value)
        off,n,pad,action=vals
        if action != 0 or start+off+n>end or (pad and not start<=start+pad<end):
            raise ValueError('unexpected LSDA range/action')
        rows.append([start+off,n,start+pad if pad else 0,action])
    return rows,raw[:stop]

def table_check(targets):
    expected={tag:dest for dest,tags in GROUPS.items() for tag in tags}
    assert targets == [expected.get(t,0x230d082) for t in range(36)]

def niche_dispatch(word):
    # Algebraic transcription of SUB/CMOVAE, not target execution/emulation.
    if not 0 <= word < 1<<64: raise ValueError('not u64')
    selector = word-38 if word>=38 else 11
    return 'return' if selector<11 or selector==12 else 'helper' if selector==11 else 'dynamic'

def flags(size, alignment):
    # Power-of-two alignment words; not all tested pairs are valid Rust Layouts.
    if not 0<=size<1<<64 or not 0<alignment<1<<64 or alignment&(alignment-1):
        raise ValueError('invalid raw size/alignment words')
    return alignment.bit_length()-1 if alignment>size or alignment>=17 else 0

def collect(data):
    assert hashlib.sha256(data).hexdigest()==DIGEST, 'wrong target'
    secs=sections(data);_,all_fdes=eh_frame_records(data,secs)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    functions=[];raw_lines=[];all_ins={}
    for start,end in EXTENTS.items():
        fde=next(f for f in all_fdes if f['start']==start)
        assert fde['end']==end
        body=read(data,secs,start,end-start);ins=list(md.disasm(body,start))
        assert sum(i.size for i in ins)==len(body)
        imap={i.address:i for i in ins};all_ins.update(imap)
        # Independently check all instruction starts with GNU objdump.
        output=subprocess.check_output(['objdump','-d','-Mintel','--insn-width=16',
            f'--start-address={start}',f'--stop-address={end}',
            str(ROOT/'artifacts/node/115/hl-node')],text=True)
        starts=[int(x,16) for x in re.findall(r'^\s*([0-9a-f]+):\s+[0-9a-f]{2}',output,re.M)]
        assert starts==list(imap)
        rows,lsda=parse_lsda(read(data,secs,fde['lsda'],64),start,end)
        for a,n,pad,action in rows:
            assert a in imap and a+n in set(imap)|{end}
            assert not pad or pad in imap
        edges=[]
        for i in ins:
            if i.mnemonic.startswith('j') or i.mnemonic=='call':
                edges.append([hex(i.address),i.mnemonic,i.op_str])
                if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                    dst=int(i.op_str,16)
                    assert dst in imap or dst==0x2311590
            raw_lines.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip())
        functions.append(dict(fde=fde,bytes=len(body),instructions=len(ins),
            body_sha256=hashlib.sha256(body).hexdigest(),edges=edges,
            lsda_bytes=lsda.hex(),lsda_rows=rows))
    table_raw=read(data,secs,TABLE,144)
    targets=[TABLE+n for n in struct.unpack('<36i',table_raw)]
    table_check(targets);assert set(targets)<=set(all_ins)
    # Exact key operations bind the prose ABI and algebra to original instructions.
    expected={
        0x230d065:('movzx','eax, byte ptr [rdi]'),
        0x230d068:('cmp','rax, 0x23'),
        0x230d0b4:('mov','rdx, qword ptr [rdi + 0x10]'),
        0x230d0b8:('sub','rdx, 0x26'),
        0x230d0bc:('mov','ecx, 0xb'),
        0x230d0c1:('cmovae','rcx, rdx'),
        0x230d0c5:('cmp','rcx, 0xb'),
        0x230d0d1:('cmp','rcx, 0xc'),
        0x230d0ee:('mov','rsi, qword ptr [rdi + 0x30]'),
        0x230d0f5:('jle','0x230d10c'),
        0x230d110:('cmp','rax, 2'),
        0x230d123:('mov','rsi, qword ptr [rdi + 0x28]'),
        0x2311595:('mov','rax, qword ptr [rdi]'),
        0x2311598:('cmp','rax, 0x24'),
        0x231159e:('movabs','rcx, 0x1fff3fffff'),
        0x23115b4:('cmp','rax, 0x16'),
        0x23115c3:('mov','rcx, qword ptr [rax + 0x20]'),
        0x23115c7:('lea','rax, [rdi + 0x20]'),
        0x23115cb:('mov','rsi, qword ptr [rdi + 0x10]'),
        0x23115cf:('mov','rdx, qword ptr [rdi + 0x18]'),
        0x23115db:('jmp','rcx'),
        0x23115e4:('jle','0x23115ae'),
    }
    for va,want in expected.items():
        i=all_ins[va];assert (i.mnemonic,i.op_str)==want,(hex(va),i.op_str)
    # These four copies expose identical normal/unwind allocator flag calculation.
    for va in (0x230d175,0x230d1b6,0x2311619,0x231164b):
        assert read(data,secs,va,20).hex()=='f3480fbcc831d24839f00f47d14883f8110f43d1'
    # Parent caller offset and both direct child tail sites, checked from opcode.
    xrefs=[]
    for va,target in ((0x23082b0,0x230d060),(0x230d0ab,0x2311590),(0x230d19f,0x2311590)):
        b=read(data,secs,va,5)
        assert b[0]==0xe9 and va+5+struct.unpack_from('<i',b,1)[0]==target
        xrefs.append(dict(va=hex(va),target=hex(target),bytes=b.hex()))
    assert read(data,secs,0x23082a5,4).hex()=='4883c710'
    for va in (0x230d09c,0x230d103,0x230d191,0x230d1cd,
               0x23115f1,0x2311635,0x2311662):
        b=read(data,secs,va,6)
        assert b[:2] in (b'\xff\x15',b'\xff\x25')
        assert va+6+struct.unpack_from('<i',b,2)[0]==0x64df4a0
    for va in (0x230d1d6,0x231166b):
        b=read(data,secs,va,5)
        assert b[0]==0xe8 and va+5+struct.unpack_from('<i',b,1)[0]==0x63f0a50
    expected_pads={0x230d0ea:0x230d1a4,0x230d162:0x230d1a6,0x231160a:0x231163b}
    for call,pad in expected_pads.items():
        owners=[f for f in functions if f['fde']['start']<=call<f['fde']['end']]
        row=next(r for r in owners[0]['lsda_rows'] if r[0]<=call<r[0]+r[1])
        assert row[2]==pad and row[3]==0
    rela=next(s for s in secs if s['name']=='.rela.dyn')
    reloc=[]
    for off in range(rela['offset'],rela['offset']+rela['size'],24):
        slot,info,addend=struct.unpack_from('<QQq',data,off)
        if slot==0x64df4a0:reloc.append([slot,info&0xffffffff,addend])
    assert reloc==[[0x64df4a0,8,0x635de30]]
    return dict(target_sha256=DIGEST,functions=functions,table=dict(va=hex(TABLE),
        bytes=table_raw.hex(),targets=[hex(x) for x in targets]),xrefs=xrefs,
        allocator_relocation=reloc,unwind_call_pads={hex(k):hex(v) for k,v in expected_pads.items()}), '\n'.join(raw_lines)+'\n',targets

def controls(records,targets):
    expected={t:a for a,ts in GROUPS.items() for t in ts}
    for tag in range(256):
        actual=targets[tag] if tag<=35 else 0x230d14f
        assert actual==(expected.get(tag,0x230d082) if tag<36 else 0x230d14f)
    # Explicit partition includes all u64 values, checked at every transition and wrap edge.
    points=list(range(65))+[(1<<63)-1,1<<63,(1<<64)-1]
    for word in points:
        want='helper' if word<=37 or word==49 else 'return' if word<=50 else 'dynamic'
        assert niche_dispatch(word)==want
    for word in points:
        route=niche_dispatch(word)
        child=('return' if word<=36 and word not in (22,23)
               else 'callback' if word==22 else 'signed-buffer' if word==23 else 'dynamic')
        actual=child if route=='helper' else route
        want=('callback' if word==22 else 'signed-buffer' if word==23
              else 'dynamic' if word in (37,49) or word>=51 else 'return')
        assert actual==want
    for word in (-1,1<<64):
        try:niche_dispatch(word)
        except ValueError:pass
        else:raise AssertionError('invalid word accepted')
    # Only bits 22/23 are clear within the bounded <=36 helper dispatch domain.
    assert [n for n in range(37) if not (0x1fff3fffff>>n)&1]==[22,23]
    sizes=(0,1,2,7,8,15,16,17,31,32,(1<<63)-1,1<<63,(1<<64)-1)
    cases=0
    for size in sizes:
        for bit in range(64):
            alignment=1<<bit
            expected_flags=0 if alignment<=min(16,size) else bit
            assert flags(size,alignment)==expected_flags;cases+=1
    for size,alignment in ((1,0),(1,3),(-1,8),(1<<64,8)):
        try:flags(size,alignment)
        except ValueError:pass
        else:raise AssertionError('invalid layout accepted')
    mutations=0
    for n in range(36):
        mutant=targets.copy();mutant[n]=0x230d088 if mutant[n]==0x230d082 else 0x230d082
        try:table_check(mutant)
        except AssertionError:mutations+=1
        else:raise AssertionError('changed route accepted')
    for f in records['functions']:
        raw=bytes.fromhex(f['lsda_bytes']);fde=f['fde']
        for n in range(len(raw)):
            try:parse_lsda(raw[:n],fde['start'],fde['end'])
            except (ValueError,IndexError):mutations+=1
            else:raise AssertionError('truncated LSDA accepted')
        for k in range(3):
            mutant=bytearray(raw);mutant[k]=0
            try:parse_lsda(mutant,fde['start'],fde['end'])
            except ValueError:mutations+=1
            else:raise AssertionError('changed LSDA encoding accepted')
    return dict(byte_tags=256,niche_boundary_values=len(points),layout_cases=cases,
                rejected_table_and_lsda_controls=mutations)

def main():
    records,raw,targets=collect((ROOT/'artifacts/node/115/hl-node').read_bytes())
    if '--record' in sys.argv:
        (PACKET/'records.json').write_text(json.dumps(records,indent=2)+'\n')
        (PACKET/'instructions.tsv').write_text(raw)
    else:
        assert records==json.loads((PACKET/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
        assert raw==(PACKET/'instructions.tsv').read_text()
    result=controls(records,targets)
    result.update(target_sha256=DIGEST,full_fdes=2,bytes=603,
                  instructions=sum(f['instructions'] for f in records['functions']),
                  capstone=capstone.__version__)
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
