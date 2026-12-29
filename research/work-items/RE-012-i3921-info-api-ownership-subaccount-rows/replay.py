#!/usr/bin/env python3
"""Static-only #115 subAccounts ownership/constructor evidence. MIT.
No target execution, emulation, compiler comparison or relocation normalization.
"""
import argparse
import hashlib
import io
import json
import struct
import sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES = {0x297acc0: 0x297ae87, 0x234e4a0: 0x234e5ed,
          0x2cfa630: 0x2cfa7f2, 0x2f135d0: 0x2f13743}
# Independent instruction expectations, not generated from saved observations.
ANCHORS = {
 0x297acfb: ('cmp','rcx, 0x64'), 0x297acff: ('jbe','0x297ad22'),
 0x297ad01: ('mov','word ptr [rbx], 0x158'),
 0x297ad28: ('lea','rsi, [rdx + 0x1330]'),
 0x297ad44: ('cmp','eax, 0x1a2'), 0x297ad49: ('jne','0x297adc6'),
 0x297ad50: ('lea','rdi, [r15 + 0x47c8]'),
 0x297ad6d: ('call','0x4716880'), 0x297ad75: ('je','0x297ae40'),
 0x297ad7b: ('mov','rcx, qword ptr [rax + 8]'),
 0x297ad7f: ('mov','rax, qword ptr [rax + 0x10]'),
 0x297ad83: ('shl','rax, 6'), 0x297ada8: ('call','0x234e4a0'),
 0x297ae40: ('movabs','rax, 0x8000000000000000'),
 0x297ae56: ('mov','word ptr [rbx], 0x1a2'),
 0x297ad14: ('test','rsi, rsi'), 0x297ae1d: ('test','rsi, rsi'),
 0x297ae60: ('test','rsi, rsi'), 0x297ae6f: ('test','rsi, rsi'),
 0x234e4c1: ('shr','r13, 6'), 0x234e4c5: ('imul','r12, r13, 0x158'),
 0x234e4cc: ('movabs','rcx, 0x17d05f417d05f400'),
 0x234e4d9: ('jbe','0x234e4e6'), 0x234e4ee: ('je','0x234e57e'),
 0x234e54c: ('call','0x2cfa630'), 0x234e551: ('mov','edx, 0x158'),
 0x234e565: ('add','r14, 0x40'), 0x234e569: ('add','r15, 0x158'),
 0x234e575: ('jne','0x234e540'), 0x234e57e: ('mov','r15d, 8'),
 0x234e584: ('xor','eax, eax'), 0x234e595: ('xor','ecx, ecx'),
 0x234e5a1: ('mov','qword ptr [rax + 0x10], rcx'),
 0x234e5da: ('call','0x2313690'),
 0x2cfa64a: ('mov','r14, qword ptr [rsi + 0x10]'),
 0x2cfa651: ('je','0x2cfa688'), 0x2cfa658: ('mov','rbp, qword ptr [r12 + 8]'),
 0x2cfa678: ('mov','rdx, r14'), 0x2cfa688: ('mov','r15d, 1'),
 0x2cfa6c8: ('call','0x2b91f90'), 0x2cfa6ea: ('mov','ecx, 1'),
 0x2cfa6ef: ('call','0x296a390'),
 0x2cfa6f4: ('mov','qword ptr [rbx + 0xa8], r14'),
 0x2cfa6fb: ('mov','qword ptr [rbx + 0xb0], r15'),
 0x2cfa702: ('mov','qword ptr [rbx + 0xb8], r14'),
 0x2cfa70c: ('mov','dword ptr [rbx + 0x140], eax'),
 0x2cfa716: ('movups','xmmword ptr [rbx + 0x130], xmm0'),
 0x2cfa71d: ('movups','xmm0, xmmword ptr [r12 + 0x2c]'),
 0x2cfa723: ('movups','xmmword ptr [rbx + 0x144], xmm0'),
 0x2cfa72a: ('mov','eax, dword ptr [r12 + 0x3c]'),
 0x2cfa72f: ('mov','dword ptr [rbx + 0x154], eax'),
 0x2cfa794: ('mov','edx, 0xa8'), 0x2cfa7cd: ('call','0x2e021a0'),
 0x2cfa7da: ('je','0x2cfa7ea'),
 0x2f13607: ('lea','rcx, [rbx + 0xa8]'),
 0x2f13638: ('lea','rcx, [rbx + 0x130]'),
 0x2f13669: ('lea','rcx, [rbx + 0x144]'),
 0x2f13696: ('lea','rcx, [rbx + 0xc0]'),
 0x2f136c0: ('call','0x2f16000'),
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True

def decode(bodies):
    return {i.address: i for va, b in bodies.items() for i in MD.disasm(b, va)}

def check_semantics(bodies):
    ins = decode(bodies)
    for a, expect in ANCHORS.items():
        i = ins[a]
        assert (i.mnemonic, i.op_str) == expect, hex(a)
    for start, end in RANGES.items():
        rows = list(MD.disasm(bodies[start], start))
        assert rows[-1].address + rows[-1].size == end
        assert sum(i.size for i in rows) == end-start
        for i in rows:
            if i.mnemonic.startswith('j'):
                assert i.operands[0].type == X86_OP_IMM
                assert i.operands[0].imm in ins, hex(i.address)
    # Normal CFG paths only: both branch edges retained, calls treated as returning.
    # Exceptional entrypoints are separately recorded; no execution is performed.
    paths = []
    def walk(a, seen):
        assert a not in seen, 'unexpected reader loop'
        i = ins[a]; path = seen + [a]
        if i.mnemonic == 'ret':
            paths.append(path); return
        if i.mnemonic.startswith('j'):
            walk(i.operands[0].imm, path)
            if i.mnemonic == 'jmp': return
        walk(a+i.size, path)
    walk(0x297acc0, [])
    for path in paths:
        assert path[-1] == 0x297ae3f
        assert any(a in path for a in [0x297ad14,0x297ae1d,0x297ae60])
        assert path.count(0x297ae29) <= 1
        if 0x297ad01 in path:
            assert 0x297ad3a not in path and 0x297ad6d not in path
        if 0x297ae40 in path:
            assert 0x297ada8 not in path
    return paths

def extract():
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA, 'target digest'
    elf = ELFFile(io.BytesIO(data))
    sections = list(elf.iter_sections())
    def read(va, n):
        s = next(s for s in sections if s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size'] and s['sh_type'] != 'SHT_NOBITS')
        off = s['sh_offset']+va-s['sh_addr']
        return data[off:off+n]
    fdes = {r['start']:r for r in eh_frame_records(data)[1]}
    bodies = {a:read(a,e-a) for a,e in RANGES.items()}
    paths = check_semantics(bodies)
    rels = {r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    dyn = elf.get_section_by_name('.dynsym')
    def reloc(slot):
        r = rels[slot]
        return {'slot':hex(slot), 'type':r['r_info_type'], 'addend':hex(r['r_addend']),
                'symbol':dyn.get_symbol(r['r_info_sym']).name}
    assert rels[0x64e6a68]['r_addend'] == 0x446af70
    assert rels[0x64df480]['r_addend'] == 0x6355830
    assert rels[0x64df4a0]['r_addend'] == 0x635de30
    assert reloc(0x64df508)['symbol'] == 'memcpy'
    ins = decode(bodies)
    calls = []
    for a,i in ins.items():
        if i.mnemonic != 'call': continue
        op = i.operands[0]
        row = {'at':hex(a)}
        if op.type == X86_OP_IMM: row['target'] = hex(op.imm)
        elif op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            row.update(reloc(a+i.size+op.mem.disp))
        else: raise AssertionError('unexpected indirect call')
        calls.append(row)
    # Caller-side xref and request-name table, freshly read, not asserted from prose.
    caller = next(MD.disasm(read(0x2a4b744,5),0x2a4b744))
    assert caller.mnemonic == 'call' and caller.operands[0].imm == 0x297acc0
    slot = 0x643a9e0 + 18*16
    ptr = rels[slot]['r_addend']; length = struct.unpack('<Q',read(slot+8,8))[0]
    assert read(ptr,length) == b'subAccounts'
    fields = [(0x45a108,4,'name'),(0x6441dc,14,'subAccountUser'),
              (0x6441ea,6,'master'),(0x644181,18,'clearinghouseState')]
    for (va,n,text),site in zip(fields,[0x2f1360e,0x2f1363f,0x2f13670,0x2f1369d]):
        assert read(va,n).decode() == text
        i=ins[site]
        assert i.mnemonic == 'lea' and i.operands[1].mem.base == X86_REG_RIP
        assert site+i.size+i.operands[1].mem.disp == va
    state_load=next(MD.disasm(read(0x2a4b72a,7),0x2a4b72a))
    assert (state_load.mnemonic,state_load.op_str) == ('mov','rdx, qword ptr [r14 + 0xb00]')
    record = {'target_sha256':SHA, 'coordinate_system':'unrebased ELF VA',
      'fdes':[dict(fdes[a], body_sha256=hashlib.sha256(bodies[a]).hexdigest()) for a in RANGES],
      'calls':calls, 'request_name':{'arm':18,'slot':hex(slot),'pointer':hex(ptr),'name':'subAccounts'},
      'reader_xref':{'at':hex(caller.address),'bytes':bytes(caller.bytes).hex(),'target':'0x297acc0'},
      'fields':[{'va':hex(a),'bytes':read(a,n).hex(),'text':t} for a,n,t in fields],
      'normal_reader_cfg_paths':[[hex(a) for a in p if ins[a].mnemonic.startswith('j') or ins[a].mnemonic in ('call','ret')] for p in paths],
      'normal_reader_path_count':len(paths), 'anchor_count':len(ANCHORS)}
    for a,e in RANGES.items(): assert fdes[a]['end'] == e
    raw=[]
    for a,e in RANGES.items():
        raw.append(f'FDE {a:#x}..{e:#x}; sha256 {hashlib.sha256(bodies[a]).hexdigest()}')
        # Full bounded reader/collector/constructor, selected serializer anchors only.
        for i in MD.disasm(bodies[a],a):
            if a != 0x2f135d0 or i.address in ANCHORS or i.mnemonic == 'call':
                raw.append(f'{i.address:#x} {bytes(i.bytes).hex():24s} {i.mnemonic} {i.op_str}'.rstrip())
    return bodies,record,'\n'.join(raw)+'\n'

def controls(bodies, record):
    # Mutate semantic operands before any whole-body hash comparison.
    cases = [(0x297acc0,0x297acfb,3,99,'length bound'),
             (0x297acc0,0x297acff,0,0x77,'unsigned branch'),
             (0x297acc0,0x297ae40,9,0x40,'missing niche'),
             (0x234e4a0,0x234e565,3,0x20,'input stride'),
             (0x234e4a0,0x234e569,3,0x50,'output stride'),
             (0x234e4a0,0x234e57e,2,0x10,'empty pointer'),
             (0x2cfa630,0x2cfa6fb,3,0xa8,'name pointer offset'),
             (0x2cfa630,0x2cfa688,2,2,'empty name pointer'),
             (0x2f135d0,0x2f13638,3,0x44,'serializer address offset')]
    for start,va,off,value,label in cases:
        changed=dict(bodies); b=bytearray(changed[start]); b[va-start+off]=value; changed[start]=bytes(b)
        try: check_semantics(changed)
        except (AssertionError,KeyError): print('REJECT',label)
        else: raise AssertionError('accepted '+label)
    # Predicate boundary controls derived from the decoded cmp/jbe, not target execution.
    bound=decode(bodies)[0x297acfb].operands[1].imm
    assert [(n,n <= bound) for n in [0,99,100,101,2**64-1]] == [(0,True),(99,True),(100,True),(101,False),(2**64-1,False)]
    assert ((2**63-1)//344)*64 == 0x17d05f417d05f400
    print('PASS unsigned length boundaries 0,99,100,101,u64::MAX; collection allocation bound')
    print(f'PASS {len(cases)} semantic corruption controls')

if __name__ == '__main__':
    ap=argparse.ArgumentParser(); ap.add_argument('--record',action='store_true'); args=ap.parse_args()
    b,r,raw=extract()
    if args.record:
        (HERE/'observations.json').write_text(json.dumps(r,indent=2)+'\n', encoding="utf-8")
        (HERE/'raw.txt').write_text(raw, encoding="utf-8")
    else:
        assert json.loads((HERE/'observations.json').read_text(encoding="utf-8")) == r, 'record mismatch'
        assert (HERE/'raw.txt').read_text(encoding="utf-8") == raw, 'raw mismatch'
    controls(b,r)
    print('PASS target',SHA)
    print('PASS 4 exact FDE extents,',len(ANCHORS),'instruction anchors,',r['normal_reader_path_count'],'normal reader CFG paths')
    print('PASS caller xref, request-name table, serializer fields, all direct/indirect calls and relocation records')
    print('Tools Python',sys.version.split()[0],'Capstone',capstone.__version__)
