"""RE-006 #3915. Test the four bytes after the 33-byte metadata field."""
import argparse
from capstone import CS_AC_WRITE, CS_AC_READ
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RSP
from query import (build, compare, check, digest, decode, sites, route, reject, ROOT, HERE2,
                   NODE, ELFFile, io, json, struct, eh_frame_records)
from replay import CASES

# Payload copy destination, outgoing record before handoff, query, finish, consumer.
# Offset zero for the input is the first byte AFTER its tag.
LAYOUT = {
    ('spot','node'):        (0x530,0x260,0x8a6,0x8c5,0xad4),
    ('spot','padding'):     (0x3d0,0xdb8,0x8ce,0x8f1,0xb1b),
    ('spot','final_word'):  (0x3e0,0xdc8,0x8d9,0x8fc,0xb26),
    ('spot','split_ready'): (0x3d0,0xdb8,0x8c3,0x8e6,0xb05),
    ('perp','node'):        (0x668,0x3a8,0x771,0x789,0x38c),
    ('perp','padding'):     (0x390,0x640,0x70e,0x726,0x37e),
    ('perp','final_word'):  (0xd8,0x388,0x71f,0x737,0x37e),
}


def targets(raw, links, base, address, ins):
    check(len(raw)==68, 'two tables')
    # PLT-independent signed deltas. The cleanup table has its own base.
    if base:
        offsets = [address+(36 if i>=9 else 0)+v-base
                   for i,v in enumerate(struct.unpack('<17i',raw))]
    else:
        check(raw==bytes(68) and [(p,k) for p,k,_ in links]==[(p,2) for p in range(0,68,4)],
              'PC32 table entries')
        offsets = [a-p%36 for p,_,a in links]
    check(all(i in ins for i in offsets), 'invalid instruction boundary')
    return offsets


def normal(ins, base, start, stop):
    # Both sides of each direct branch up to the record handoff.
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        check(pc in ins, 'branch boundary')
        seen.add(pc)
        if pc == stop:
            continue
        i = ins[pc]
        if i.mnemonic.startswith('j'):
            check(i.operands[0].type==X86_OP_IMM, 'unexpected indirect jump')
            todo.append(i.operands[0].imm-base)
            if i.mnemonic=='jmp':
                continue
        check(i.mnemonic not in ('ret','ud2'),'unexpected exit')
        todo.append(pc+i.size)
    check(stop in seen, 'no handoff')
    return sorted(seen)


def access(ins, pcs, start, mode):
    found = []
    for pc in pcs:
        i = ins[pc]
        if i.mnemonic in ('lea','nop'):
            continue
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RSP and op.access & mode:
                check(not op.mem.index,'indexed stack')
                if op.mem.disp < start+4 and start < op.mem.disp+op.size:
                    found.append(pc)
    return found


def trace(code, base, venue, mode, data, links, address, rel, table):
    ins = decode(code,base)
    entries = targets(data,links,base,address,ins)
    spot = venue=='spot'
    size = 712 if spot else 696
    payload,out,q,f,end = LAYOUT[venue,mode]
    pending,ready = entries[6:8]
    if base:
        refs = [p for p,i in ins.items() if i.mnemonic=='lea' and 'rip' in i.op_str
                and i.address+i.size+i.disp in (address,address+36)]
        check(refs==([0x11b,0xba1] if spot else [0x14c,0xa5c]),'table refs')
    else:
        refs = [(p,b) for p,k,b,name in rel if k==2 and '.rodata.' in name]
        check([b for p,b in refs]==[-4,32], 'table addends')
        for p,_ in refs:
            check(ins[p-3].mnemonic=='lea' and ins[p-3].disp_offset==3,'table load')
        for pc,label in [(q,'query'),(f,'finish'),(end,'accept')]:
            check([pc+2,9,-4,label] in rel,label)
    lsda,rows=sites(table)
    pads=[]
    for pc in [q,f,end]:
        pad, = [p for x,n,p,a in rows if x<=pc<x+n]
        route(ins,rows,pc,pad)
        check(pad>0,'missing cleanup')
        pads.append(pad)
    check(pads[0]==pads[1]!=pads[2],'exception edges')
    widths=[i.operands[1].imm for i in ins.values() if i.mnemonic=='mov'
            and i.op_str.startswith('edx, 0x') and i.operands[1].imm>=128]
    check(widths==([704,600,144,600,256,648]+[296]*8+[584,584,600,600] if spot else
                   [688,672,184,696,296,696,152,632]+[288]*8+[568,568,632]), 'widths')
    # Follow the two dispatch arms only up to the output address setup.
    # Perp does an additional bounds check and 696-byte copy after joining.
    stop=end if spot else (0x358 if base else 0x34d)
    join=stop if spot else (0x320 if base else 0x311)
    p=normal(ins,base,pending,join)
    r=normal(ins,base,ready,join)
    check(q in p and f in p and q not in r and f not in r,'query arm')
    # Input offsets are relative to record start: size-12 on Pending
    # and size-4 on Ready. Output ends at out+size.
    last=out+size-4
    src=payload+size-20
    def effects(ins):
        reads=access(ins,p,src,CS_AC_READ)
        writes=access(ins,p,last,CS_AC_WRITE)
        check(len(reads)==int(mode=='final_word'),'Pending tail read')
        check(len(writes)==int(mode=='final_word' or (spot and mode!='split_ready')),
              'output tail store')
        if spot:
            passed=access(ins,r,src+8,CS_AC_READ)
            check(len(passed)==int(mode!='split_ready'),'Ready tail read')
            check(access(ins,r,last,CS_AC_WRITE)==writes,'shared tail')
            check(ins[end-29].op_str==f'rsi, [rsp + {out:#x}]','spot handoff')
        else:
            passed=[]
            check(ins[stop].op_str=='edx, 0x2b8' and
                  ins[stop+8].op_str==f'rsi, [rsp + {out:#x}]','perp copy')
        return reads,passed,writes
    reads,passed,writes=effects(ins)
    points=reads+passed+writes
    copy_at=0xf8 if spot else (0xf4 if base else 0xfd)
    expected={copy_at:f'mov edx, {size-8:#x}',
              copy_at+5:f'lea rdi, [rsp + {payload:#x}]'}
    if spot and writes:
        slot={'node':0x64,'padding':0x24,'final_word':0x4c}[mode]
        expected[passed[0]] = f'mov eax, dword ptr [rsp + {src+8:#x}]'
        expected[passed[0]+7] = f'mov dword ptr [rsp + {slot:#x}], eax'
        expected[writes[0]-4] = f'mov eax, dword ptr [rsp + {slot:#x}]'
        expected[writes[0]] = f'mov dword ptr [rsp + {last:#x}], eax'
        spill=access(ins,p,slot,CS_AC_WRITE)
        check(spill=={'node':[],'padding':[0x61a],'final_word':[0x5a5]}[mode], 'Pending spill')
        if mode=='padding':
            expected[0x61a]='mov dword ptr [rsp + 0x24], r15d'
        if mode=='final_word':
            expected[0x59e]='mov eax, dword ptr [rsp + 0x694]'
            expected[0x5a5]='mov dword ptr [rsp + 0x4c], eax'
    if not spot:
        # Two 16-byte moves and a final byte begin 11 bytes into Metadata.
        start=next(pc for pc in p if pc>f and ins[pc].op_str==f'rax, [rsp + {payload:#x}]')
        for delta,text in [(0,f'lea rax, [rsp + {payload:#x}]'),
                           (8,'movups xmm0, xmmword ptr [rax + 0x283]'),
                           (15,'movups xmm1, xmmword ptr [rax + 0x293]'),
                           (22,f'lea rcx, [rsp + {out+8:#x}]'),
                           (30,'movups xmmword ptr [rcx + 0x28b], xmm0'),
                           (37,'movups xmmword ptr [rcx + 0x29b], xmm1'),
                           (44,'movzx eax, byte ptr [rax + 0x2a3]'),
                           (51,'mov byte ptr [rcx + 0x2ab], al')]:
            expected[start+delta]=text
    def verify(decoded):
        effects(decoded)
        for pc,label in expected.items():
            check(pc in decoded and decoded[pc].mnemonic+' '+decoded[pc].op_str==label,
                  (hex(pc),label))
    verify(ins)
    controls=sorted(set(points+list(expected)+[end-29 if spot else stop+8]))
    for pc in controls:
        bad=bytearray(code)
        bad[pc+ins[pc].size-1]^=1
        reject(verify,decode(bytes(bad),base))
    for i in (6,7):
        if base:
            bad=bytearray(data)
            bad[i*4+3]^=0x40
            reject(targets,bytes(bad),links,base,address,ins)
        else:
            altered=[row.copy() for row in links]
            altered[i][2]+=0x40000000
            reject(targets,data,altered,base,address,ins)
    return dict(table=data.hex(),links=links,entries=entries,refs=refs,lsda=lsda,pads=pads,
                widths=widths,reads=reads,passed=passed,writes=writes,controls=len(controls)+2,
                effects=[[hex(pc),ins[pc].bytes.hex(),ins[pc].mnemonic+' '+ins[pc].op_str]
                         for pc in controls])


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    node=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(digest(node)==NODE,'target')
    image=ELFFile(io.BytesIO(node))
    def read(va,n):
        p,=image.address_offsets(va,n)
        return node[p:p+n]
    fdes={r['start']:r for r in eh_frame_records(node)[1]}
    print('RE-006 #3915',NODE)
    blob=bytearray()
    results=[]
    native={}
    for venue in ['perp','spot']:
        for mode in ['padding','final_word']+(['split_ready'] if venue=='spot' else []):
            obj=build(False,venue,mode)
            check(obj==build(False,venue,mode),'repeat')
            print(venue,mode,'two builds and host tests')
            for name,a,_,_,address in CASES:
                cfg,key=name.split('_')
                if cfg!=venue:
                    continue
                row=fdes[a]
                original=read(a,row['end']-a)
                if mode=='padding':
                    native[hex(a)]=trace(original,a,cfg,'node',read(address,68),[],address,[],
                                         read(row['lsda'],256))
                raw,rel,table=obj[key]
                item=compare(a,original,obj[key],len(blob))
                blob.extend(raw)
                item.update(fde=row,mode=mode,trace=trace(raw,0,cfg,mode,*obj[key+'_table'],
                                                          None,rel,table))
                results.append(item)
    controls=sum(r['controls'] for r in native.values())+sum(r['trace']['controls'] for r in results)
    print(len(results),'comparisons,',len(blob),'Rust bytes,',controls,'controls')
    for name,data in [('tail.bin',blob),('tail.json',(json.dumps(
            dict(node=NODE,native=native,results=results),separators=(',',':'), sort_keys=True)+'\n').encode())]:
        path=HERE2/name
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes()==data,name)


if __name__=='__main__':
    main()
