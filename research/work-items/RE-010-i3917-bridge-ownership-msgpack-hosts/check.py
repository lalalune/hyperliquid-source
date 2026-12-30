#!/usr/bin/env python3
"""MIT. Offline structural ownership proof; never executes captured instructions."""
import bisect, hashlib, json, struct, sys
from pathlib import Path
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import elf_index, fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
HOSTS = [0x1a8b7e0, 0x3204ab0, 0x4af2d60]
VISITORS = [(0x28641d0,0x2864d00),(0x4445a30,0x4446560),(0x5ae4080,0x5ae4620)]
SIZE = 1769

def require(ok, why):
    if not ok: raise ValueError(why)

def analyse(data):
    require(hashlib.sha256(data).hexdigest() == SHA, 'target digest')
    sections = elf_index.sections(data)
    def read(va,n):
        matches=[s for s in sections if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']]
        require(len(matches)==1,'file-backed range')
        s=matches[0]; off=s['offset']+va-s['address']; return data[off:off+n]
    _, fdes=fde_extents.eh_frame_records(data,sections)
    starts={f['start']:f for f in fdes}
    md=Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
    output=[]; normals=[]; tables=[]; selected=[]
    for base,(byte_vis,str_vis) in zip(HOSTS,VISITORS):
        f=starts[base]; require(f['end']==base+SIZE and f['lsda'] is not None,'FDE extent/LSDA')
        require(base+1 not in starts and base+SIZE not in starts,'boundary controls')
        body=read(base,SIZE); rows=list(md.disasm(body,base)); byoff={i.address-base:i for i in rows}
        require(sum(i.size for i in rows)==SIZE,'complete linear decode')
        norm=bytearray(body); masks=[]; refs=[]; branches=[]
        for i in rows:
            off=i.address-base
            for op in i.operands:
                if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    target=i.address+i.size+op.mem.disp
                    masks.append((off+i.disp_offset,i.disp_size)); refs.append([hex(off),'rip',hex(target)])
            if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM:
                target=i.operands[0].imm
                require(target in starts or target==0x63f0a50,'direct call target FDE/PLT')
                masks.append((off+i.imm_offset,i.imm_size)); refs.append([hex(off),'call',hex(target)])
            elif i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
                target=i.operands[0].imm-base
                require(target in byoff,'branch instruction boundary')
                branches.append([hex(off),hex(target)])
        for off,n in masks: norm[off:off+n]=b'\0'*n
        normals.append(bytes(norm))
        require(byoff[0x421].operands[0].imm==byte_vis and byoff[0x4ab].operands[0].imm==byte_vis and byoff[0x4d6].operands[0].imm==str_vis,'visitor ownership')
        local_tables=[]
        # 0..0xe0 cached marker discriminants, then C7..D8 extension dispatch.
        for off,count in [(0x81,225),(0xc3,18)]:
            ins=byoff[off]; va=ins.address+ins.size+ins.operands[1].mem.disp
            raw=read(va,count*4); dest=[va+x-base for x in struct.unpack('<'+'i'*count,raw)]
            require(all(d in byoff for d in dest),'table target boundary')
            local_tables.append(dest)
            refs.append([hex(off),'table',hex(va),count,hashlib.sha256(raw).hexdigest()])
        tables.append(local_tables)
        # Independent expected MessagePack extended-marker partition, not read from table.
        expected={0xc1:0x250,0xc4:0x28e,0xc5:0x1da,0xc6:0x1bb,
                  0xd9:0x312,0xda:0x2de,0xdb:0x32d,0xdc:0x2b1,0xdd:0x267,0xde:0x1f4,0xdf:0x225}
        for marker in range(0xc0,0xe0):
            want=expected.get(marker,0xb0 if marker in (0xc7,0xc8,0xc9,0xd4,0xd5,0xd6,0xd7,0xd8) else 0x92)
            require(local_tables[0][marker]==want,'marker partition')
        # Raw instruction anchors for borrowed slices, UTF-8 split and error replacement.
        anchors={0x410:'test dl, dl',0x412:'je',0x494:'call',0x49a:'cmp dword ptr [rsp], 1',
                 0x49e:'jne',0x4b0:'cmp byte ptr [rsp + 0x20], 9',0x4b5:'jne',
                 0x528:'mov byte ptr [r15], 7',0x544:'call'}
        for off,prefix in anchors.items():
            i=byoff[off]; require((i.mnemonic+' '+i.op_str).startswith(prefix),'handoff anchor '+hex(off))
        for i in rows:
            off=i.address-base
            if off<0xb4 or 0x3e3<=off<0x4e0 or 0x51b<=off<0x549:
                selected.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}')
        output.append({'start':hex(base),'end':hex(f['end']),'fde':hex(f['fde']),'lsda':hex(f['lsda']),
                       'sha256':hashlib.sha256(body).hexdigest(),'instructions':len(rows),
                       'masks':[list(x) for x in masks],'references':refs,'direct_cfg_edges':branches})
    require(normals[0]==normals[1]==normals[2],'sibling structural equality')
    require(tables[0]==tables[1]==tables[2],'sibling table equality')
    # These controls exercise the comparator, not a behavioral target emulator.
    controls=[]
    for off in (0xa,0x13,0x3e2,0x412,0x49a,0x4b4,0x52b):
        changed=bytearray(normals[0]); changed[off]^=1
        require(bytes(changed)!=normals[1],'code mutation was masked'); controls.append(hex(off))
    for index in (0,0x7f,0x80,0x90,0xa0,0xc0,0xc1,0xc4,0xd9,0xdf,0xe0):
        altered=list(tables[0][0]); altered[index]+=1
        require(altered!=tables[1][0],'table mutation'); controls.append('table:'+hex(index))
    # Whole executable-section rel32 scan, then validate instruction boundaries
    # by decoding the containing FDE from its entry. This excludes byte lookalikes.
    incoming=[]; rejected=0; ordered=sorted(starts)
    for section in sections:
        if not section['flags'] & 4 or section['type']==8: continue
        raw=data[section['offset']:section['offset']+section['size']]; pos=-1
        while True:
            pos=raw.find(b'\xe8',pos+1)
            if pos<0 or pos+5>len(raw): break
            site=section['address']+pos
            target=site+5+struct.unpack_from('<i',raw,pos+1)[0]
            if target not in HOSTS: continue
            ix=bisect.bisect_right(ordered,site)-1
            owner=starts[ordered[ix]] if ix>=0 else None
            if owner is None or site>=owner['end']:
                rejected+=1; continue
            decoded=list(md.disasm(read(owner['start'],owner['end']-owner['start']),owner['start']))
            matched=next((i for i in decoded if i.address==site and i.mnemonic=='call'),None)
            if matched is None:
                rejected+=1; continue
            at=decoded.index(matched)
            previous=decoded[at-1]
            require(previous.mnemonic=='mov' and previous.op_str=='edx, 1','caller byte-mode argument')
            require(any(i.mnemonic=='cmp' and i.op_str=='cl, 9' for i in decoded[at+1:at+6]),'caller success tag')
            for i in decoded[at-1:at+6]:
                selected.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}')
            table_ins=next(i for i in decoded[at+1:at+15] if i.mnemonic=='lea' and any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP for o in i.operands))
            table_va=table_ins.address+table_ins.size+table_ins.operands[1].mem.disp
            destinations=[table_va+d for d in struct.unpack('<6i',read(table_va,24))]
            insmap={i.address:i for i in decoded}; arms=[]
            for variant,entry in enumerate(destinations):
                pending=[entry]; seen=set(); success=[]
                while pending:
                    pc=pending.pop()
                    if pc in seen: continue
                    seen.add(pc); require(pc in insmap,'caller CFG boundary')
                    i=insmap[pc]
                    if i.mnemonic=='mov' and i.op_str.startswith('word ptr [rbx],'):
                        value=i.operands[1].imm
                        require(value==9+(variant<<8),'caller variant ownership')
                        if owner['end']-owner['start']==789:
                            store_ix=decoded.index(i); before=decoded[store_ix-6:store_ix]
                            require(before[-1].mnemonic=='jne','unit suffix success branch')
                            require(any(j.mnemonic=='cmp' and j.op_str=='sil, 0xc0' for j in before),'unit nil marker')
                            for j in before:
                                selected.append(f'{j.address:#x}\t{j.bytes.hex()}\t{j.mnemonic} {j.op_str}')
                        success.append(hex(pc)); selected.append(f'{pc:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}')
                        continue
                    if i.mnemonic in ('ret','ud2'): continue
                    if i.mnemonic.startswith('j'):
                        require(i.operands[0].type==X86_OP_IMM,'unexpected caller indirect edge')
                        pending.append(i.operands[0].imm)
                        if i.mnemonic=='jmp': continue
                    pending.append(pc+i.size)
                require(len(success)==1,'one success store per variant')
                arms.append({'variant':variant,'entry':hex(entry),'success_store':success[0],'cfg_instructions':len(seen)})
            incoming.append({'suffix_nil_checked':owner['end']-owner['start']==789,'variant_table':hex(table_va),'variant_arms':arms,'site':hex(site),'target':hex(target),'owner_start':hex(owner['start']),
                             'owner_end':hex(owner['end']),'owner_fde':hex(owner['fde'])})
    require(all(any(int(x['target'],16)==host for x in incoming) for host in HOSTS),'incoming ownership')
    return {'direct_callers':incoming,'rejected_rel32_lookalikes':rejected,'target_sha256':SHA,'capstone':capstone.__version__,'hosts':output,
            'normalized_sha256':hashlib.sha256(normals[0]).hexdigest(),
            'table_relative_targets':tables[0], 'structural_mutations_detected':controls,
            'boundary_controls':6,'extended_marker_checks':96,
            'claim':'static structural ownership only; no execution or Rust identity'}, selected

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    result,rows=analyse(data)
    damaged=bytearray(data); damaged[0]^=1
    try: analyse(damaged)
    except ValueError as e: require(str(e)=='target digest','digest control reason')
    else: raise AssertionError('digest control accepted')
    packet=Path(__file__).resolve().parent
    if '--record' in sys.argv:
        (packet/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
        (packet/'selected-instructions.tsv').write_text('va\tbytes\tinstruction\n'+'\n'.join(rows)+'\n', encoding="utf-8")
    else:
        require(json.loads((packet/'observations.json').read_text(encoding="utf-8"))==result,'record replay')
        require((packet/'selected-instructions.tsv').read_text(encoding="utf-8")=='va\tbytes\tinstruction\n'+'\n'.join(rows)+'\n','raw replay')
    print(json.dumps({'hosts':3,'bytes':3*SIZE,'instructions':[x['instructions'] for x in result['hosts']],
                      'marker_checks':96,'caller_variant_checks':36,'nil_suffix_checks':18,'structural_controls':len(result['structural_mutations_detected']),
                      'boundary_controls':6,'digest_control':1,'result':'PASS'}))
if __name__=='__main__': main()
