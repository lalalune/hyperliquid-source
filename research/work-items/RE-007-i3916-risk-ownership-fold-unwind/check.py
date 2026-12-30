#!/usr/bin/env python3
"""MIT. Static LSDA/CFG and vector-cleanup ownership proof. Never runs target code."""
import io
import json
import sys
import struct
import hashlib
import importlib.util
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
READER = ROOT/'research/work-items/RE-007-node115-risk-mark-collect/verify.py'
spec = importlib.util.spec_from_file_location('reader', READER)
v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
START = 0x24e5d00
MD = Cs(CS_ARCH_X86, CS_MODE_64); MD.detail = True

def uleb(data, pos):
    value = 0
    for shift in range(0, 70, 7):
        if pos >= len(data): raise ValueError('truncated ULEB')
        b = data[pos]; pos += 1; value |= (b & 127) << shift
        if b < 128: return value, pos
    raise ValueError('oversize ULEB')

def parse_lsda(data, base, end, boundaries):
    assert data[:3] == bytes([255,255,1]), 'unsupported LSDA encoding'
    length, pos = uleb(data,3); stop = pos + length
    assert stop <= len(data), 'truncated call-site table'
    rows = []
    while pos < stop:
        fields = []
        for _ in range(4):
            value,pos = uleb(data,pos); fields.append(value)
        begin,size,pad,action = fields
        assert action == 0, 'not cleanup-only'
        lo,hi = base+begin,base+begin+size
        assert lo in boundaries and (hi in boundaries or hi == end)
        assert base <= lo < hi <= end
        landing = base+pad if pad else 0
        assert not landing or landing in boundaries
        if rows: assert rows[-1]['end'] <= lo, 'overlapping rows'
        rows.append(dict(start=lo,end=hi,landing=landing,action=action))
    assert pos == stop
    return rows,data[:stop]

def read_va(t,va,n):
    for sec in t.secs.values():
        if sec['addr'] <= va and va+n <= sec['addr']+sec['size'] and sec['type'] != 8:
            p=sec['offset']+va-sec['addr']; return t.blob[p:p+n]
    raise ValueError('unmapped VA')

def require(ins,va,mn,op):
    assert (ins[va].mnemonic,ins[va].op_str)==(mn,op),hex(va)

def ownership(ins):
    for va,mn,op in [
      (0x24e5d0e,'mov','r14, rsi'),(0x24e5d69,'mov','rbp, qword ptr [r14]'),
      (0x24e5d6c,'mov','r10, qword ptr [r14 + 8]'),(0x24e5e0c,'mov','qword ptr [rsp + 8], r10'),
      (0x24e5e85,'movups','xmm0, xmmword ptr [r14]'),(0x24e5e89,'movaps','xmmword ptr [rsp + 0x10], xmm0'),
      (0x24e5e9e,'lea','rdi, [rsp + 0x10]'),
      (0x24e5f3b,'mov','rbx, rax'),(0x24e5f3e,'mov','rax, qword ptr [rsp + 0x10]'),
      (0x24e5f43,'test','rax, rax'),(0x24e5f46,'je','0x24e5f7f'),
      (0x24e5f48,'mov','rbp, rax'),(0x24e5f4b,'mov','rax, qword ptr [rsp + 0x18]'),
      (0x24e5f50,'mov','qword ptr [rsp + 8], rax'),(0x24e5f55,'jmp','0x24e5f63'),
      (0x24e5f57,'jmp','0x24e5f5b'),(0x24e5f59,'jmp','0x24e5f5b'),
      (0x24e5f5b,'mov','rbx, rax'),(0x24e5f5e,'test','rbp, rbp'),(0x24e5f61,'je','0x24e5f7f'),
      (0x24e5f63,'shl','rbp, 3'),(0x24e5f67,'lea','rsi, [rbp*2]'),
      (0x24e5f6f,'add','rsi, rbp'),(0x24e5f72,'mov','rdi, qword ptr [rsp + 8]'),
      (0x24e5f77,'xor','edx, edx'),(0x24e5f7f,'mov','rdi, rbx'),(0x24e5f82,'call','0x63f0a50')]:
        require(ins,va,mn,op)

def main():
    t=v.Target();size=t.fde_extent(START);assert size==647
    body=t.read(START,size); ins={i.address:i for i in MD.disasm(body,START)}
    assert sum(i.size for i in ins.values())==size
    for i in ins.values():
        if i.mnemonic.startswith('j') and i.operands[0].type == X86_OP_IMM:
            assert i.operands[0].imm in ins
    f=t.secs['.eh_frame']; fde_va=t._fdes[0][START]
    with v.TARGET.open('rb') as handle:
        elf=ELFFile(handle)
        cfi=CallFrameInfo(io.BytesIO(elf.get_section_by_name('.eh_frame').data()),f['size'],f['addr'],elf.get_dwarf_info().structs,for_eh_frame=True)
        fde=cfi._parse_entry_at(fde_va-f['addr'])
        assert fde['initial_location']==START and fde['address_range']==size
        assert fde.cie.augmentation_dict['LSDA_encoding']==27
        lsda=fde.lsda_pointer
    assert lsda==0x222a00
    rows,raw=parse_lsda(read_va(t,lsda,64),START,START+size,ins)
    expected=[(0x24e5e4c,0x24e5e5d,0x24e5f5b),(0x24e5e9e,0x24e5ea9,0x24e5f3b),
              (0x24e5f1d,0x24e5f2a,0x24e5f59),(0x24e5f2c,0x24e5f39,0x24e5f57),
              (0x24e5f39,0x24e5f87,0)]
    assert [(r['start'],r['end'],r['landing']) for r in rows]==expected
    ownership(ins)
    relsec=t.secs['.rela.dyn']
    rels=[struct.unpack_from('<QQq',t.blob,p) for p in range(relsec['offset'],relsec['offset']+relsec['size'],24)]
    calls=[]
    expected_dest={0x24e5e57:0x44d9060,0x24e5ea3:0x59621c0,0x24e5f24:0x1680cbf,
                   0x24e5f33:0x1680cbf,0x24e5f79:0x635de30,0x24e5f82:0x63f0a50}
    for i in ins.values():
        if i.mnemonic!='call':continue
        owner=[r for r in rows if r['start']<=i.address and i.address+i.size<=r['end']]
        assert len(owner)==1
        slot=0
        if i.operands[0].type==X86_OP_IMM: dst=i.operands[0].imm
        else:
            slot=i.address+i.size+i.operands[0].mem.disp
            rs=[r for r in rels if r[0]==slot];assert len(rs)==1 and rs[0][1]==8
            dst=rs[0][2]
        assert dst==expected_dest[i.address]
        calls.append(dict(site=hex(i.address),slot=hex(slot),target=hex(dst),landing=hex(owner[0]['landing'])))
    assert len(calls)==6
    controls=[]
    def reject(name,fn):
        try:fn()
        except (AssertionError,ValueError,KeyError):controls.append(name)
        else:raise AssertionError('control survived: '+name)
    def check_table(data):
        observed,_=parse_lsda(data,START,START+size,ins)
        assert [(r['start'],r['end'],r['landing']) for r in observed]==expected
    changed=raw.replace(bytes.fromhex('d904'),bytes.fromhex('d704'),1)
    assert changed!=raw
    reject('merged distinct bounds landing pads',lambda:check_table(changed))
    reject('truncated LSDA',lambda:parse_lsda(raw[:-1],START,START+size,ins))
    reject('wrong encoding',lambda:parse_lsda(b'\xfe'+raw[1:],START,START+size,ins))
    reject('landing not instruction boundary',lambda:parse_lsda(raw,START,START+size,{a:i for a,i in ins.items() if a!=0x24e5f59}))
    reject('FDE shortened',lambda:parse_lsda(raw,START,START+size-1,ins))
    for va,index,name in [(0x24e5f3e,-1,'wrong grow capacity slot'),(0x24e5f4b,-1,'wrong grow pointer slot'),
                           (0x24e5f57,1,'wrong panic landing edge'),(0x24e5f63,-1,'wrong allocation byte stride')]:
        blob=bytearray(ins[va].bytes);blob[index]^=1
        altered=dict(ins);altered.update({i.address:i for i in MD.disasm(bytes(blob),va)})
        reject(name,lambda:ownership(altered))
    for a in [START+1,START+size]:reject('non-FDE '+hex(a),lambda a=a:t.fde_extent(a))
    result=dict(target_sha256=v.TARGET_SHA256,reader_sha256=v.sha(READER.read_bytes()),
      fde_va=hex(fde_va),start=hex(START),end=hex(START+size),body_sha256=v.sha(body),
      lsda_va=hex(lsda),lsda_hex=raw.hex(),rows=rows,calls=calls,controls=controls,
      instructions=len(ins),tools=dict(capstone=capstone.__version__))
    excerpt='va\tbytes\tmnemonic\toperands\n'+'\n'.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}'.rstrip() for i in ins.values() if i.address>=0x24e5f1d or i.address in [0x24e5d69,0x24e5d6c,0x24e5e0c,0x24e5e85,0x24e5e89,0x24e5e9e])+'\n'
    if '--write' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(HERE/'cleanup.tsv').write_text(excerpt, encoding="utf-8")
    else:
        assert json.loads((HERE/'observations.json').read_text(encoding="utf-8"))==result
        assert (HERE/'cleanup.tsv').read_text(encoding="utf-8")==excerpt
    print(f'PASS #115: {len(ins)} instructions, 5 LSDA rows, all 6 calls assigned, 4 distinct landing pads, {len(controls)} controls')
    print('Pricing and bounds preserve original allocation; grow cleanup uses stack copy; zero capacity skips free; nonzero passes capacity*24 and flags 0.')
    print('No captured execution; all five extent mismatches remain open.')
if __name__=='__main__':main()
