#!/usr/bin/env python3
"""MIT. Static ELF contracts and integer proof. No captured code execution."""
import argparse, hashlib, json, struct, sys
from pathlib import Path
import capstone
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EXTENTS={0x55aca20:0x55b271b,0x55b2720:0x55b841b,0x42017d0:0x4201841,
         0x446aef0:0x446af68,0x446af70:0x446b06e,0x421a8b0:0x421a9cc}
def need(ok,msg):
    if not ok: raise ValueError(msg)
def derive(data,bounds=None):
    ss=sections(data)
    def off(a):
        s=next(s for s in ss if s['type']!=8 and s['address']<=a<s['address']+s['size'])
        return s['offset']+a-s['address']
    def raw(a,n):return data[off(a):off(a)+n]
    if bounds is None:
        _,fs,_=fde_extents(data);bounds={f['start']:f for f in fs}
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins={};ext=[]
    for a,z in EXTENTS.items():
        f=bounds[a];need(f['end']==z,'FDE end')
        body=raw(a,z-a);decoded=list(md.disasm(body,a))
        need(sum(i.size for i in decoded)==len(body),'complete decoding')
        ins.update({i.address:i for i in decoded})
        ext.append(dict(start=hex(a),end=hex(z),file_offset=hex(off(a)),fde=hex(f['fde']),cie=hex(f['cie']),sha256=hashlib.sha256(body).hexdigest()))
    rs=next(s for s in ss if s['name']=='.rela.dyn');rel={};relpos={}
    for p in range(rs['offset'],rs['offset']+rs['size'],24):
        a,i,v=struct.unpack_from('<QQq',data,p)
        if i==8:rel[a]=v;relpos[a]=p
    lines=[];edges=[]
    def at(a,m,o):
        i=ins[a];need((i.mnemonic,i.op_str)==(m,o),f'contract {a:x}: {i.mnemonic} {i.op_str}')
        lines.append(f'{a:#x}\t{i.bytes.hex()}\t{m} {o}')
    def edge(a,slot,target):
        i=ins[a];need(i.mnemonic in ('call','jmp'),'edge opcode')
        o=i.operands[0];need(o.type==capstone.x86.X86_OP_MEM and i.reg_name(o.mem.base)=='rip','edge operand')
        actual=a+i.size+o.mem.disp
        need(actual==slot and rel.get(actual)==target,f'edge {a:x}')
        edges.append(dict(site=hex(a),slot=hex(slot),target=hex(target),bytes=i.bytes.hex(),relocation_file_offset=hex(relpos[slot])))
    for delta,registry,parallel in [(0,0x1330,0x4630),(0x5d00,0x7c0,0x3ac0)]:
        def c(a,m,o):at(a+delta,m,o)
        contracts=[
          (0x55ae257,'mov','rcx, qword ptr [rsp + 0x320]'),
          (0x55ae25f,'cmp','rcx, 0x64'),
          (0x55ae263,'ja',hex(0x55af2c3+delta)),
          (0x55ae269,'mov','rax, qword ptr [rsp + 0x50]'),
          (0x55ae26e,'lea',f'rsi, [rax + {registry:#x}]'),
          (0x55ae275,'mov','rdx, qword ptr [rsp + 0x318]'),
          (0x55ae27d,'lea','rdi, [rsp + 0xf0]'),
          (0x55ae28b,'movabs','r14, 0x8000000000000000'),
          (0x55ae295,'movzx','ebx, word ptr [rsp + 0xf0]'),
          (0x55ae29d,'cmp','ebx, 0x1a2'),
          (0x55ae2a3,'jne',hex(0x55af90e+delta)),
          (0x55ae2a9,'mov','r15, qword ptr [rsp + 0xf8]'),
          (0x55ae2b1,'mov','rsi, qword ptr [rsp + 0x318]'),
          (0x55ae2b9,'mov','rdx, qword ptr [rsp + 0x320]'),
          (0x55ae2c1,'lea','rdi, [rsp + 0xf0]'),
          (0x55ae2c9,'mov','rcx, r15'),
          (0x55ae2d2,'movzx','ebx, word ptr [rsp + 0xf0]'),
          (0x55ae2da,'cmp','ebx, 0x1a2'),
          (0x55ae2e0,'jne',hex(0x55af90e+delta)),
          (0x55ae2e6,'cmp','qword ptr [r15 + 0x378], r14'),
          (0x55ae2ed,'jne',hex(0x55b05b8+delta)),
          (0x55ae2f3,'mov','bx, 0x156'),
          (0x55ae2f7,'jmp',hex(0x55af9f9+delta)),
          (0x55b05b8,'mov','r15, qword ptr [rsp + 0xf8]'),
          (0x55b05c0,'mov','rcx, qword ptr [rsp + 0x50]'),
          (0x55b05e5,'mov','rbx, rcx'),
          (0x55b0612,'cmp','dword ptr [rsp + 0xf0], 1'),
          (0x55b061a,'jne',hex(0x55b094c+delta)),
          (0x55b0a62,'mov','rdi, rbx'),
          (0x55b0a65,'add',f'rdi, {parallel:#x}'),
          (0x55b0a6c,'movabs','rcx, 0x346dc5d63886594b'),
          (0x55b0a76,'mov','rax, r15'),
          (0x55b0a79,'mul','rcx'),
          (0x55b0a7c,'shr','rdx, 0xb'),
          (0x55b0a80,'mov','rsi, rdx'),
          (0x55b0a89,'add','rax, 0x1e0'),
          (0x55b0a97,'mov','rsi, rax'),
          (0x55b0a9a,'mov','rdx, r15'),
          (0x55b0a9d,'call','0x4dcab10')]
        for a,m,o in contracts:c(a,m,o)
        for a,slot,target in [(0x55ae285,0x64e7c60,0x446aef0),
                              (0x55ae2cc,0x64e69b8,0x421a8b0),
                              (0x55b060c,0x64e7c70,0x3be2390),
                              (0x55b0a83,0x64e6b10,0x42017d0)]:
            edge(a+delta,slot,target)
        # Selected success blocks: validate local def-use preservation between calls.
        # Nonvolatile preservation by callees is the System V ABI assumption.
        for lo,hi,names in [(0x55ae2b1,0x55ae2f3,{'r15','r14'}),
                            (0x55b05c0,0x55b0612,{'r15'}),
                            (0x55b05e8,0x55b0612,{'rbx'}),
                            (0x55b094c,0x55b0aa2,{'r15','rbx'})]:
            for a,i in ins.items():
                if lo+delta<=a<hi+delta:
                    need(not names.intersection(i.reg_name(r) for r in i.regs_access()[1]),'preserved register overwritten')
    edge(0x446af62,0x64e6a68,0x446af70)
    for a,m,o in [
        (0x446af99,'mov','r12, qword ptr [rsi + 8]'),
        (0x446afb0,'add','r12, 0x510'),
        (0x446b007,'mov','qword ptr [rbx + 8], r12'),
        (0x421a8d4,'mov','eax, 0x2710'),
        (0x421a8d9,'mul','qword ptr [rcx + 0x50]'),
        (0x421a8dd,'jo','0x421a9b1'),
        (0x421a8e3,'mov','r15, rax'),
        (0x421a8ee,'xor','r14d, r14d'),
        (0x421a8f1,'mov','r12, rax'),
        (0x421a900,'add','r14, 0x20'),
        (0x421a904,'inc','r12'),
        (0x421a90c,'cmp','r12, r15'),
        (0x421a90f,'jb','0x421a9a4'),
        (0x421a933,'mov','rax, qword ptr [rsp + 8]'),
        (0x421a938,'mov','qword ptr [rax + 8], r12'),
        (0x421a93c,'mov','word ptr [rax], 0x1a2')]:at(a,m,o)
    for a,m,o in [(0x42017d5,'cmp','rsi, qword ptr [rdi + 0x10]'),
                   (0x42017d9,'jae','0x42017fd'),(0x42017db,'mov','rbx, rsi'),
                   (0x42017de,'shl','rbx, 9'),(0x42017e2,'add','rbx, qword ptr [rdi + 8]'),
                   (0x42017ef,'call','0x42320d0'),(0x42017f4,'mov','rax, rbx'),
                   (0x42017fd,'mov','word ptr [rsp], 0x156')]:at(a,m,o)
    return dict(target_sha256=SHA,extents=ext,edges=edges),'\n'.join(lines)+'\n',off,bounds
def division_proof(magic=0x346dc5d63886594b,shift=75):
    # n=10000*q+r. Result is q+floor((q*e+r*m)/2**75).
    # Nonnegative e makes the error monotone in q, so endpoints bound all q.
    scale=1<<shift;e=10000*magic-scale
    need(e>=0,'negative division error')
    for r in range(10000):
        q=((1<<64)-1-r)//10000
        need(0<=r*magic<scale and q*e+r*magic<scale,'division residue proof')
    return dict(divisor=10000,magic=hex(magic),product_shift=shift,residues=10000,domain='all unsigned 64-bit integers',rounding_excess=e)
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');args=p.parse_args()
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(hashlib.sha256(data).hexdigest()==SHA,'target digest')
    result,raw,off,bounds=derive(data);result['division_proof']=division_proof()
    controls=[]
    for label,a in [('registry_receiver',0x55ae271),('result_tag',0x55ae29f),
                    ('row_metadata_field',0x55ae2e9),('scalar_reload',0x55b05bb),
                    ('parallel_receiver',0x55b0a68),('division_constant',0x55b0a6e),
                    ('map_field',0x55b0a8b),('map_key_register',0x55b0a9c),
                    ('second_state_receiver',0x55b3f71),('helper_stride',0x42017e1),
                    ('lookup_GOT_edge',0x55ae287)]:
        b=bytearray(data);b[off(a)]^=1
        try:derive(b,bounds)
        except (ValueError,KeyError):controls.append(label)
        else:raise ValueError('accepted '+label)
    # An excessive multiplier or wrong shift fails the all-domain proof.
    # Adjacent +1 is NOT necessarily wrong for this bounded u64 domain.
    for m,s in [(0x346dc5d63886594a,75),(0x346dc5d63886694b,75),(0x346dc5d63886594b,74)]:
        try:division_proof(m,s)
        except ValueError:controls.append(f'division_{m:x}_{s}')
        else:raise ValueError('accepted division mutation')
    wrong={k:dict(v) for k,v in bounds.items()}
    wrong[0x55aca20]['end']+=1
    try:derive(data,wrong)
    except ValueError:controls.append('FDE_end')
    else:raise ValueError('accepted wrong FDE')
    b=bytearray(data);b[0]^=1
    need(hashlib.sha256(b).hexdigest()!=SHA,'digest corruption')
    controls.append('target_digest')
    # Explicit boundary witnesses for the mathematical owner projection.
    boundary=[]
    for n in (0,1,9999,10000,10001,19999,20000,(1<<64)-1):
        q=(n*0x346dc5d63886594b)>>75
        need(q==n//10000,'division boundary')
        boundary.append({'asset':n,'row_index':q})
    result['boundary_cases']=boundary
    result['index_association_control']={
        'row_pdi':3,'local_9999':39999//10000,'local_10000':40000//10000,
        'meaning':'Association with the original PDI requires local index < 10000; this packet does not prove that invariant.'}
    result['negative_controls']=controls
    text=json.dumps(result,indent=2)+'\n'
    if args.write:
        (HERE/'observations.json').write_text(text, encoding="utf-8");(HERE/'contracts.tsv').write_text(raw, encoding="utf-8")
    else:
        need((HERE/'observations.json').read_text(encoding="utf-8")==text,'observation mismatch')
        need((HERE/'contracts.tsv').read_text(encoding="utf-8")==raw,'raw mismatch')
    print(f'PASS: 2 caller projections, {len(result["edges"])} resolved edges, 6 complete FDE extents, 10000-residue all-u64 division proof, {len(controls)} rejected controls')
    print(f'Python {sys.version.split()[0]}; Capstone {capstone.__version__}; static only')
if __name__=='__main__':main()
