#!/usr/bin/env python3
"""Static call partition of a retained compiler-produced connect poll; MIT."""
import argparse
import hashlib
import io
import json
import platform
import sys
from pathlib import Path
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'tools'))
from fde_extents import eh_frame_records
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = '232768be2cec20fa11a7129aac2e69752e66e61b5ea5702333655bbfdb563905'
START, SIZE = 0x5ab2680, 2009
RAW = ROOT / 'research/work-items/RE-012-node115-connect-poll/rebuilt.hex'
# Explicit CFG-layout correspondence, NOT ordinal equality. Native success
# label-free/drop/install precedes error-label-free; source places error first.
PAIR = list(range(53))
PAIR[24:28] = [25, 26, 27, 24]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def decode(code, base):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(code, base))
    assert sum(i.size for i in ins) == len(code), 'complete decode'
    out = []
    for i in ins:
        if i.mnemonic != 'call':
            continue
        op = i.operands[0]
        r = dict(offset=i.address-base, bytes=i.bytes.hex(), operand=i.op_str)
        if op.type == X86_OP_IMM:
            r.update(kind='direct', destination=op.imm,
                     field=i.imm_offset, width=i.imm_size)
        elif op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            r.update(kind='rip-slot', destination=i.address+i.size+op.mem.disp,
                     field=i.disp_offset, width=i.disp_size)
        else:
            r.update(kind='opaque')
        out.append(r)
    return out


def partition(a, b):
    forward, backward = {}, {}
    for i,j in enumerate(PAIR):
        x,y = a[i],b[j]
        assert x['kind'] == y['kind'], ('call kind', i,j)
        if x['kind'] == 'opaque':
            assert x['bytes'] == y['bytes']
            continue
        k,l = (x['kind'],x['destination']), (y['kind'],y['destination'])
        assert forward.setdefault(k,l) == l, ('split destination', i,j)
        assert backward.setdefault(l,k) == k, ('merged destination', i,j)
    return len(forward)


def run():
    blob = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert sha(blob) == TARGET
    elf = ELFFile(io.BytesIO(blob))
    def read(va,n):
        for s in elf.iter_sections():
            if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size']:
                return s.data()[va-s['sh_addr']:va-s['sh_addr']+n]
        raise AssertionError(hex(va))
    _, frames = eh_frame_records(blob)
    fdes = [(f['start'],f['end']-f['start']) for f in frames]
    assert (START,SIZE) in fdes
    native = read(START,SIZE)
    source = bytes.fromhex(RAW.read_text(encoding="utf-8"))
    assert len(source)==2066 and sha(source)==SOURCE
    a,b = decode(native,START),decode(source,0)
    assert len(a)==len(b)==53
    count=partition(a,b)
    assert native[0x579:0x57f].hex()=='4183fe02734a'
    assert source[0x588:0x58e].hex()=='4183fe027569'
    boundary = [{'tag':tag, 'target_replace':tag<2, 'source_replace':tag!=2}
                for tag in (0,1,2,3,0x7fffffff,0xffffffff)]
    # Retain only the small cleanup region, never a whole disassembly dump.
    lines=[]
    for name,code,base,lo,hi in [('target',native,START,0x570,0x60f),
                              ('archived-source',source,0,0x580,0x650)]:
        lines.append(name)
        for i in Cs(CS_ARCH_X86,CS_MODE_64).disasm(code,base):
            if lo <= i.address-base < hi:
                lines.append(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    assert (HERE/'cleanup.txt').read_text(encoding="utf-8")=='\n'.join(lines)+'\n'

    # Capture actual dynamic relocation records; do not infer callee identity
    # from a pointer-shaped word or normalize a non-RIP indirect operand.
    reloc={}
    for sec in elf.iter_sections():
        if sec['sh_type'] != 'SHT_RELA': continue
        symbols=elf.get_section(sec['sh_link']) if sec['sh_link'] else None
        for r in sec.iter_relocations():
            reloc[r['r_offset']] = dict(type=r['r_info_type'], addend=r['r_addend'],
                symbol=symbols.get_symbol(r['r_info_sym']).name if symbols and r['r_info_sym'] else None)
    for r in a:
        if r['kind']=='rip-slot':
            rr=reloc.get(r['destination'])
            assert rr is not None
            r['relocation']=rr
            r['slot_raw']=read(r['destination'],8).hex()
            if rr['type']==8:
                r['resolved']=rr['addend']
        if r['kind']=='direct': r['resolved']=r['destination']
        if 'resolved' in r:
            r['callee_fdes']=[{'start':s,'size':n} for s,n in fdes if s==r['resolved']]
    # Every decoded rel32 field is individually corrupted. Check that the
    # decoded destination moves (not merely the whole-body hash).
    mutations=0
    for code,base,rows in [(native,START,a),(source,0,b)]:
        for index,r in enumerate(rows):
            if r['kind']=='opaque': continue
            assert r['width']==4
            changed=bytearray(code)
            changed[r['offset']+r['field']] ^= 1
            new=decode(changed,base)
            assert new[index]['destination'] != r['destination']
            mutations+=1
    # A repeated target class cannot silently split or alias another class.
    import copy
    bad=copy.deepcopy(b)
    bad[9]['destination']+=1
    try: partition(a,bad)
    except AssertionError: pass
    else: raise AssertionError('split control accepted')
    bad=copy.deepcopy(b)
    bad[22]['destination']=bad[9]['destination']
    try: partition(a,bad)
    except AssertionError: pass
    else: raise AssertionError('merge control accepted')
    assert sum(r['kind']=='opaque' for r in a)==7
    return dict(target_sha256=TARGET, native=dict(start=START,end=START+SIZE,sha256=sha(native)),
        compiler_output=dict(path=str(RAW.relative_to(ROOT)),size=len(source),sha256=SOURCE,
            coordinate='relative to unknown linked function base; negative addresses permitted'),
        native_calls=a, source_calls=b, native_to_source_ordinals=PAIR,
        static_calls_per_body=46, opaque_calls_per_body=7, destination_classes=count,
        displacement_mutations=mutations, alias_negative_controls=2,
        boundary_tag_controls=boundary, full_body_identity=False, new_build=False, normalization_masks=[],
        boundary_controls='authenticated ELF; complete 2009-byte FDE; 2066-byte archived body; full instruction decode')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');args=p.parse_args()
    report=run();text=json.dumps(report,indent=2)+'\n'
    if args.write: (HERE/'calls.json').write_text(text, encoding="utf-8")
    else: assert (HERE/'calls.json').read_text(encoding="utf-8")==text, 'record drift'
    print(json.dumps({k:report[k] for k in ('static_calls_per_body','opaque_calls_per_body','destination_classes','displacement_mutations','alias_negative_controls','full_body_identity','new_build')}))
    print('Python',platform.python_version(),'Capstone',capstone.__version__)
