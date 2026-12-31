#!/usr/bin/env python3
"""MIT. Static #115 two-poll evidence replay; never executes captured code."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import platform
import re
import struct
import subprocess
import capstone
from capstone.x86 import X86_REG_RIP
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PRIOR = ROOT/'research/work-items/RE-002-i3929-harness-same-extent-census'

def require(ok, why):
    if not ok:
        raise ValueError(why)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def rejects(fn):
    try:
        fn()
    except ValueError:
        return True
    raise ValueError('negative control accepted')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='refresh only this packet outputs')
    args = parser.parse_args()
    node = ROOT/'artifacts/node/115/hl-node'
    blob = node.read_bytes()
    require(sha(blob) == DIGEST, 'target digest')
    elf = ELFFile(io.BytesIO(blob))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    def read(a, n):
        for s in elf.iter_sections():
            if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= a and a+n <= s['sh_addr']+s['sh_size']:
                off = s['sh_offset']+a-s['sh_addr']
                return blob[off:off+n]
        raise ValueError('unmapped address')
    frames = {}
    pattern = re.compile(r'^([a-f0-9]+) +[a-f0-9]+ +[a-f0-9]+ FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)')
    eh = elf.get_section_by_name('.eh_frame')
    with subprocess.Popen(['readelf','--debug-dump=frames',str(node)], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            m = pattern.search(line)
            if m:
                off,a,b = [int(v,16) for v in m.groups()]
                if a in (0x16d82c0,0x294f520):
                    require(a not in frames,'duplicate selected FDE')
                    frames[a] = (b,eh['sh_addr']+off)
        require(proc.wait() == 0,'readelf failed')
    require(set(frames)=={0x16d82c0,0x294f520},'FDE set')
    rel = {r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    dynsym = elf.get_section_by_name('.dynsym')
    imported = {r['r_offset']:dynsym.get_symbol(r['r_info_sym']).name for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==6}
    def rip(i):
        return i.address+i.size+i.disp
    raw = []
    bodies, insns, records = {}, {}, []
    for a,(end,fde) in sorted(frames.items()):
        delta,size = struct.unpack('<iI',read(fde+8,8))
        require(fde+8+delta==a and a+size==end,'FDE decoding')
        b=read(a,size); code=list(md.disasm(b,a)); by={i.address:i for i in code}
        require(sum(i.size for i in code)==size,'complete linear decode')
        bodies[a]=b; insns[a]=by
        tables=[]; calls=[]
        for k,i in enumerate(code):
            if i.mnemonic=='lea' and i.op_str.startswith('rcx, [rip') and k+3<len(code) and code[k+3].mnemonic=='jmp' and code[k+3].op_str=='rax':
                count=5 if not tables else 4
                base=rip(i); data=read(base,count*4)
                targets=[base+d for d in struct.unpack('<'+'i'*count,data)]
                require(all(t in by for t in targets),'table instruction boundaries')
                tables.append(dict(dispatch=hex(code[k+3].address),base=hex(base),entries=count,bytes=data.hex(),targets=[hex(t) for t in targets]))
            if i.mnemonic=='call':
                row=dict(address=hex(i.address),bytes=i.bytes.hex(),operand=i.op_str)
                if i.operands[0].type==capstone.CS_OP_IMM:
                    row.update(kind='direct',destination=hex(i.operands[0].imm))
                elif i.operands[0].type==capstone.CS_OP_MEM and i.operands[0].mem.base==X86_REG_RIP:
                    slot=rip(i); row.update(kind='rip-slot',slot=hex(slot),destination=hex(rel[slot]) if slot in rel else imported.get(slot,'unresolved'))
                else:
                    row['kind']='indirect-unresolved'
                calls.append(row)
        require(len(tables)==3,'three coroutine dispatch tables')
        # Counts are a selected valid-state domain (5,4,4), not a proof of safety for arbitrary bytes.
        boundary_control=rejects(lambda: require(int(tables[0]['targets'][0],16)+1 in by,'middle of instruction'))
        excerpts = [(a,a+0x40)]
        if a==0x16d82c0:
            excerpts += [(0x16d84f0,0x16d8513),(0x16d85fc,0x16d8626),(0x16d86af,0x16d86ca),(0x16d8711,0x16d8736),(0x16d8778,0x16d8792),(0x16d87dd,0x16d87ff)]
        else:
            excerpts += [(0x294f758,0x294f784),(0x294f862,0x294f904),(0x294f981,0x294f99c),(0x294f9d6,0x294f9ff),(0x294fa42,0x294fa5f),(0x294faa3,0x294fac2)]
        raw.append('TARGET '+hex(a))
        for lo,hi in excerpts:
            raw.append('slice '+hex(lo)+'..'+hex(hi))
            for i in code:
                if lo<=i.address<hi: raw.append(f'{i.address:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}')
        records.append(dict(start=hex(a),end=hex(end),length=size,fde=hex(fde),sha256=sha(b),instruction_count=len(code),tables=tables,calls=calls,negative_table_boundary_rejected=boundary_control))
    census_bytes=(PRIOR/'census.json').read_bytes()
    census=json.loads(census_bytes)
    row,=[r for r in census['records'] if r['start']==0x16d82c0]
    archive=(PRIOR/'bodies.bin').read_bytes()
    src=archive[row['source_offset']:row['source_offset']+row['source_body_len']]
    target=bodies[0x16d82c0]
    require(sha(src)==row['source_body_sha256'] and sha(target)==row['target_body_sha256'],'archive identity')
    require(len(src)==len(target)==2065,'full extent comparison')
    mask={r['offset']+j for r in row['relocations'] for j in range(r['width'])}
    differences={i for i,(x,y) in enumerate(zip(src,target)) if x!=y}
    residual=sorted(differences-mask)
    require(residual==[567,578,1112,1216,1311],'residual offsets')
    source_ins={i.address:i for i in md.disasm(src,0x16d82c0)}
    changes=[]
    for a,t in insns[0x16d82c0].items():
        s=source_ins[a]
        require((s.size,s.mnemonic)==(t.size,t.mnemonic),'instruction shape')
        if any(a-0x16d82c0<=r<a-0x16d82c0+t.size for r in residual):
            changes.append(dict(address=hex(a),source_bytes=s.bytes.hex(),target_bytes=t.bytes.hex(),source=s.mnemonic+' '+s.op_str,target=t.mnemonic+' '+t.op_str))
    # Decode actual operands to compute tag tests; do not mask or patch constants.
    def operand(code,a):
        i=code[a]
        return (i.operands[1].imm if i.operands[1].type==capstone.CS_OP_IMM else i.operands[1].mem.disp) & ((1<<64)-1)
    def tags(code,locs):
        first,adjust,second,cleanup,final=locs
        m=(1<<64)-1
        f=operand(code,first); s=operand(code,second)
        return dict(first_pending=hex((f+operand(code,adjust))&m),first_resumed_test=hex((f+1)&m),second_pending=hex((s+1)&m),cleanup_test=hex((s+operand(code,cleanup))&m),final_test=hex(operand(code,final)))
    for code,inc,lea in [(source_ins,0x16d86b6,0x16d8728),(insns[0x16d82c0],0x16d86b6,0x16d8728),(insns[0x294f520],0x294f988,0x294f9ed)]:
        require(code[inc].mnemonic=='inc' and code[inc].op_str=='r15','first resumed increment')
        require(code[lea].mnemonic=='lea' and code[lea].op_str=='rax, [r14 + 1]','second pending increment')
    locs=[0x16d84f5,0x16d84ff,0x16d8716,0x16d877d,0x16d87dd]
    src_tags=tags(source_ins,locs); target_tags=tags(insns[0x16d82c0],locs)
    other_tags=tags(insns[0x294f520],[0x294f75d,0x294f767,0x294f9db,0x294fa47,0x294faa3])
    require(target_tags==other_tags,'two target tag sets')
    require(src_tags['first_pending']==target_tags['first_pending']==hex((1<<63)+4),'compensated first pending')
    require(src_tags['cleanup_test']==target_tags['cleanup_test']==hex((1<<63)+3),'compensated cleanup')
    require(src_tags['second_pending']==hex((1<<63)+8) and target_tags['second_pending']==hex((1<<63)+7),'changed second pending')
    require(src_tags['final_test']==hex((1<<63)+7) and target_tags['final_test']==hex((1<<63)+6),'changed final test')
    # A constant-field corruption must remain visible despite the relocation-only mask.
    damaged=bytearray(src); damaged[567]^=1
    require(sorted({i for i,(x,y) in enumerate(zip(damaged,target)) if x!=y}-mask)!=residual,'constant corruption rejected')
    cleanup=[dict(start='0x16d85fc',end='0x16d8626',bytes=42),dict(start='0x294f862',end='0x294f904',bytes=162)]
    result=dict(target_sha256=DIGEST,scope='two complete FDEs; selected valid-state jump tables; no runtime execution',functions=records,archive_comparison=dict(census_sha256=sha(census_bytes),bodies_sha256=sha(archive),source_body_sha256=sha(src),source_offset=row['source_offset'],source_build=row['source_build'],source_symbol=row['source_symbol'],length=2065,raw_different_bytes=len(differences),relocation_mask_bytes=len(mask),mask_policy='Only archived compiler relocation offset/width fields; no constant mask',residual_offsets=residual,changed_instructions=changes,source_tags=src_tags,target_tags=target_tags,negative_constant_control=True),second_target=dict(candidate_status='No fresh rebuild available; archived 2065-byte candidate is 151 bytes shorter than complete 2216-byte target',tags=other_tags,cleanup_regions=cleanup,cleanup_expansion=120,remaining_extent_difference=31),limits=['Call targets recorded but not independently reconstructed or qualified here','Selected table entry counts 5/4/4 do not establish arbitrary-state validity','No source build succeeded; no new byte-equivalence credit','No unwind CFG or complete semantic equivalence claim'])
    require(len(bodies[0x294f520])==2216,'second full extent')
    raw.extend(['ARCHIVED SOURCE RESIDUALS']+[json.dumps(r,sort_keys=True) for r in changes])
    outputs={'measurements.json':json.dumps(result,indent=2,sort_keys=True)+'\n','raw-evidence.txt':'\n'.join(raw)+'\n'}
    for name,text in outputs.items():
        if args.write: (HERE/name).write_text(text)
        else: require((HERE/name).read_text()==text,'replay mismatch '+name)
    print('PASS target identity; two actual FDEs; 3 dispatch tables per poll; five residual bytes; two invariant and three changing tag expressions; controls', flush=True)
    print('PASS archived comparison: 2065 bytes, 189 raw differences, 212 relocation bytes, 5 residual bytes', flush=True)
    print('PASS second FDE: 2216 bytes; cleanup region expansion 120/151 bytes; no equivalence claim', flush=True)
    print('Python',platform.python_version(),'Capstone',capstone.__version__,'pyelftools',elftools.__version__, flush=True)

if __name__=='__main__': main()
