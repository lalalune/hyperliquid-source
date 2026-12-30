#!/usr/bin/env python3
"""Static event ABI materialization checks. Never executes captured instructions."""
import argparse, importlib.util, json, struct, io
from elftools.elf.elffile import ELFFile
from pathlib import Path
P=Path(__file__).resolve().parent
R=P.parents[2]
s=importlib.util.spec_from_file_location('prior',R/'research/work-items/RE-001-i3914-l1-shared-rebuild-token-pair/check.py')
c=importlib.util.module_from_spec(s);s.loader.exec_module(c)
m=c.m
# These are instruction observations, not function-name assertions.
SEQUENCES={
 'uint-inputs-and-zero-limbs':(0x44e6b1a,[('mov','rax, qword ptr [r15]'),('xorps','xmm0, xmm0'),('movups','xmmword ptr [rbx + 0x10], xmm0'),('mov','qword ptr [rbx + 0x20], 0'),('mov','rcx, qword ptr [r15 + 8]'),('movups','xmmword ptr [rbx + 0x38], xmm0'),('mov','qword ptr [rbx + 0x48], 0'),('mov','rdx, qword ptr [r15 + 0x10]'),('movups','xmmword ptr [rbx + 0x60], xmm0'),('mov','qword ptr [rbx + 0x70], 0')]),
 'three-uint-tags':(0x44e6b4c,[('mov','byte ptr [rbx], 4'),('mov','qword ptr [rbx + 8], rax'),('mov','byte ptr [rbx + 0x28], 4'),('mov','qword ptr [rbx + 0x30], rcx'),('mov','byte ptr [rbx + 0x50], 4'),('mov','qword ptr [rbx + 0x58], rdx')]),
 'flatten-input':(0x169e44a,[('mov','rax, qword ptr [rsp + 0x18]'),('mov','rcx, qword ptr [rsp + 0x20]'),('mov','rdx, qword ptr [rsp + 0x28]'),('shl','rdx, 5'),('add','rdx, rcx'),('mov','qword ptr [rsp + 0x48], 0'),('mov','qword ptr [rsp + 0x80], 0'),('mov','qword ptr [rsp + 0xb8], rcx'),('mov','qword ptr [rsp + 0xc0], rcx'),('mov','qword ptr [rsp + 0xc8], rax'),('mov','qword ptr [rsp + 0xd0], rdx'),('lea','rsi, [rsp + 0x48]'),('mov','rdi, r13'),('call','0x169bf30')]),
 'word-copy-loop':(0x169c080,[('movups','xmm0, xmmword ptr [r15]'),('movups','xmm1, xmmword ptr [r15 + 0x10]'),('add','r15, 0x20'),('movups','xmmword ptr [r13 + rbp + 0x10], xmm1'),('movups','xmmword ptr [r13 + rbp], xmm0'),('add','rbp, 0x20'),('cmp','r15, r14'),('jne','0x169c080')]),
 'vec-output':(0x169c112,[('mov','rax, qword ptr [rsp + 0x40]'),('mov','qword ptr [rax], rbx'),('mov','qword ptr [rax + 8], r13'),('mov','qword ptr [rax + 0x10], rbp')]),
}

def verify_sequences(read):
    rows=[]
    for key,(start,want) in SEQUENCES.items():
        ins=list(c.md.disasm(read(start,160),start))[:len(want)]
        m.need([(i.mnemonic,i.op_str) for i in ins]==want,'sequence '+key)
        body=b''.join(i.bytes for i in ins)
        rows.append(dict(id=key,start=hex(start),end=hex(start+len(body)),hex=body.hex()))
    return rows

def candidate(directory):
    found=[]
    for p in (directory/'release/deps').glob('event_flatten*.rcgu.o'):
        for n,b,rs in m.functions(p):
            if 'flatten_words' in n:
                elf=ELFFile(io.BytesIO(p.read_bytes()))
                syms=elf.get_section_by_name('.symtab')
                matches=[sym for sym in syms.iter_symbols() if 'flatten_words' in sym.name and sym.entry.st_info.type=='STT_FUNC']
                m.need(len(matches)==1 and matches[0].entry.st_size==len(b),'full compiler function extent')
                found.append((b,rs))
    m.need(len(found)==1,'one complete compiler section')
    return found[0]

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--objects',type=Path);ap.add_argument('--write',action='store_true');args=ap.parse_args()
    image=m.Image((R/'artifacts/node/115/hl-node').read_bytes())
    ext={f['start']:f['end'] for f in m.eh_frame_records(image.data,image.sections)[1]}
    old=None if args.write else json.loads((P/'records.json').read_text(encoding="utf-8"))
    body,rels=candidate(args.objects) if args.objects else (bytes.fromhex(old['candidate']['hex']),old['candidate']['relocations'])
    windows=[];asm=[]
    for start,end in [(0x44e6af0,0x44e6c34),(0x169e350,0x169e59b),(0x169bf30,0x169c18a)]:
        m.need(ext[start]==end,'complete FDE')
        ins,calls,branches=c.instructions(image,start,end)
        windows.append(dict(start=hex(start),end=hex(end),sha256=m.sha(image.read(start,end-start)),calls=calls,branches=branches))
        if start==0x169bf30:
            asm.extend(f'{i.address:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)
    seq=verify_sequences(image.read)
    m.need(0x47b72c+struct.unpack('<i',image.read(0x47b72c+4*4,4))[0]==0x169dce3,'Uint classification table')
    m.need(0x47b754+struct.unpack('<i',image.read(0x47b754+4*4,4))[0]==0x169dfd4,'Uint head table')
    # The event adapter's encoder call uses the real ELF RELATIVE slot.
    m.need(image.relative[0x64e0140]==0x169e350,'ABI encoder slot')
    m.need(image.read(0x44e6b7a,5)==bytes.fromhex('ba03000000'),'three tokens')
    # Resolve all prior compiler relocation operands anew. This is reused proof,
    # not newly reconstructed coverage. Keep the minimal-build mismatch separate.
    prior=json.loads((R/'research/work-items/RE-005-node115-domain-separator/records.json').read_text(encoding="utf-8"))
    row=next(r for r in prior['records'] if r['start']==0x169bf30)
    m.need(m.sha(image.read(row['start'],602))==row['target_body_sha256'],'prior body digest')
    packed=bytes.fromhex((R/'research/work-items/RE-005-node115-domain-separator/rebuilt.hex').read_text(encoding="utf-8"))
    previous=packed[row['source_offset']:row['source_offset']+602]
    m.need(m.sha(previous)==row['source_body_sha256'],'prior compiler digest')
    rels_prior=[dict(r,width=4) for r in row['relocations']]
    reused_comparison=m.bp.compare(previous,image.read(0x169bf30,602),rels_prior)
    m.need(reused_comparison['relocation_qualified'],'prior full-body comparison')
    elf=ELFFile(io.BytesIO(image.data)); imports={}
    for sec in elf.iter_sections():
        if sec.header.sh_type=='SHT_RELA':
            syms=elf.get_section(sec.header.sh_link)
            for rel in sec.iter_relocations():
                if rel.entry.r_info_sym:imports[rel.entry.r_offset]=syms.get_symbol(rel.entry.r_info_sym).name
    bound=[]
    for r in row['relocations']:
        at=row['start']+r['offset'];dest=at+4+struct.unpack('<i',image.read(at,4))[0]
        m.need(dest==r['destination'],'prior relocation destination')
        if 'callee' in r:m.need(image.relative[dest]==r['callee'],'prior call binding')
        if r['symbol']=='memcpy':m.need(imports.get(dest)=='memcpy','memcpy imported')
        bound.append(dict(offset=r['offset'],kind=r['kind'],symbol=r['symbol'],destination=hex(dest),callee=hex(r['callee']) if 'callee' in r else None))
    m.need(len(body)!=602,'unexpected new candidate: review full comparison')
    doc=dict(target_sha256=m.SHA256,windows=windows,sequences=seq,prior_operand_bindings=bound,
             reused_comparison=reused_comparison,
             candidate=dict(size=len(body),sha256=m.sha(body),hex=body.hex(),relocations=rels,status='extent-mismatch',target_size=602),
             flatten_state=dict(front_flag=0,back_flag=0,base_offset=112,current_offset=120,capacity_offset=128,end_offset=136,word_size=32))
    if args.write:
        (P/'records.json').write_text(json.dumps(doc,indent=2)+'\n', encoding="utf-8");(P/'observations.asm').write_text('\n'.join(asm)+'\n', encoding="utf-8")
    else:m.need(doc==old,'deterministic record replay')
    # Structural controls test the interpretation, independently of whole-ELF hash.
    for at,new in [(0x169e45c,b'\x04'),(0x169e465,b'\x01'),(0x169c08c,b'\x10'),(0x44e6b4e,b'\x03')]:
        def corrupt(va,n):
            b=bytearray(image.read(va,n))
            if va<=at<va+n:b[at-va]=new[0]
            return bytes(b)
        m.rejected(lambda:verify_sequences(corrupt),'sequence')
    m.rejected(lambda:m.Image(image.data[:-1]),'target digest')
    m.rejected(lambda:m.need(ext[0x169bf30]==0x169c189,'FDE'),'FDE')
    print(f'PASS: 3 complete FDEs authenticated; event caller initializes empty front/back and 32-byte middle stride; 10 prior operand bindings; candidate {len(body)}/602 extent mismatch retained; 6 corruption controls')
if __name__=='__main__':main()
