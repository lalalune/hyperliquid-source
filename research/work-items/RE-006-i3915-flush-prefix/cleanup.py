"""RE-006 #3915. Dispatch of Single, Pending and Ready to six concrete pair drops."""
import argparse
from query import (build, compare, check, digest, decode, reject, ROOT, HERE2, NODE, ELFFile,
                   io, json, eh_frame_records)
from replay import CASES, unwind
from tail import targets

# Selected slot, displacement relative to the input tag, call VA.
DROPS = {
    'perp': [(4,8,0x5949290), (6,8,0x594af20), (7,0,0x59485b0)],
    'spot': [(4,8,0x594b2c0), (6,8,0x594c490), (7,0,0x594ac40)],
}


def follow(ins, entry, start, base, rel, callee):
    # Follow a nonzero flag. Calls are the stopping points. Two branches
    # can converge before the LEA or at the actual call.
    pc=entry
    path=[]
    argument=False
    while True:
        check(pc in ins and pc not in path and len(path)<6, 'cleanup block')
        path.append(pc)
        i=ins[pc]
        if pc==entry:
            check(i.mnemonic=='cmp' and i.op_str.startswith('byte ptr [rsp')
                  and i.op_str.endswith('], 0'),'flag')
        elif len(path)==2:
            check(i.mnemonic in ('jne','je'), 'flag test')
        if i.mnemonic=='call':
            check(argument and i.size==5, 'call setup')
            if base:
                check(i.operands[0].imm==callee,'direct call')
            else:
                names=[name for p,k,b,name in rel if (p,k,b)==(pc+1,4,-4)]
                check(len(names)==1 and 'drop_in_place$LT$batch..Inline$GT$' in names[0],
                      'Inline PLT32')
            return path
        if i.mnemonic=='lea':
            check(i.op_str==f'rdi, [rsp + {start:#x}]' and not argument,'drop address')
            argument=True
        check(i.mnemonic in ('cmp','je','jne','jmp','lea'),'unexpected instruction')
        pc=i.operands[0].imm-base if i.mnemonic in ('jmp','jne') else pc+i.size


def skipped(ins, entry, offset, base, rel, iterator):
    # The zero flag skips the payload release. It still owns the iterator.
    pc=entry+ins[entry].size
    j=ins[pc]
    check(j.mnemonic in ('je','jne'), 'zero flag')
    pc=j.operands[0].imm-base if j.mnemonic=='je' else pc+j.size
    path=[]
    if ins[pc].mnemonic=='jmp':
        path.append(pc)
        pc=ins[pc].operands[0].imm-base
    path.append(pc)
    check(ins[pc].mnemonic=='lea' and ins[pc].op_str==f'rdi, [rsp + {offset:#x}]',
          'remainder')
    pc+=ins[pc].size
    path.append(pc)
    check(ins[pc].mnemonic=='call' and ins[pc].size==5,'iterator call')
    if base:
        check(ins[pc].operands[0].imm==iterator,'iterator address')
    else:
        names=[name for p,k,b,name in rel if (p,k,b)==(pc+1,4,-4)]
        check(len(names)==1 and 'IntoIter$LT$batch..Incoming$GT$' in names[0],
              'iterator PLT32')
    return path


def route(code, base, meta, venue, rel):
    ins=decode(code,base)
    entries=targets(bytes.fromhex(meta['table']),meta['links'],base,
                    meta.get('address'),ins)
    check(entries==meta['entries'],'table')
    # Perp Rust removes the Small arm from the front of this switch.
    # The node and spot Rust keep it at index zero.
    adjust=int(not base and venue=='perp')
    pc=0x999 if adjust else None
    if adjust:
        check([(ins[x].mnemonic,ins[x].op_str) for x in (0x98c,0x990,0x995,pc,0x99c)]==
              [('sub','rcx, 2'),('mov','eax, 7'),('cmovae','rax, rcx'),
               ('dec','rax'),('cmp','rax, 7')], 'shifted switch')
    offset=({'perp':0x660,'spot':0x528} if base else {'perp':0x388,'spot':0x3c8})[venue]
    routes=[]
    for slot,disp,callee in DROPS[venue]:
        index=slot-adjust
        start=entries[9+index]
        path=follow(ins,start,offset+disp,base,rel,callee)
        reject(follow,ins,start,offset+(8-disp),base,rel,callee)
        if base:
            reject(follow,ins,start,offset+disp,base,rel,callee+1)
        else:
            reject(follow,ins,start,offset+disp,base,
                   [r for r in rel if r[0]!=path[-1]+1],callee)
        it_offset=({'perp':0x58,'spot':0x78} if base else {'perp':0x38,'spot':0x58})[venue]
        iterator=0x594c310 if venue=='perp' else 0x594d4d0
        skip=skipped(ins,start,it_offset,base,rel,iterator)
        reject(skipped,ins,start,it_offset+8,base,rel,iterator)
        if base:
            reject(skipped,ins,start,it_offset,base,rel,iterator+1)
        else:
            reject(skipped,ins,start,it_offset,base,[r for r in rel if r[0]!=skip[-1]+1],iterator)
        routes.append(dict(skipped=[[hex(x),ins[x].bytes.hex(),ins[x].mnemonic+' '+ins[x].op_str]
                                    for x in skip],slot=slot,index=index,offset=disp,call=path[-1],
                           callee=hex(callee) if base else 'Inline',
                           path=[[hex(x),ins[x].bytes.hex(),ins[x].mnemonic+' '+ins[x].op_str]
                                 for x in path]))
    check(len({r['call'] for r in routes})==(3 if base else (2 if adjust else 1)),
          'distinct sites')
    return routes


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    node=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(digest(node)==NODE,'target')
    image=ELFFile(io.BytesIO(node))
    def read(a,n):
        p,=image.address_offsets(a,n)
        return node[p:p+n]
    fdes={r['start']:r for r in eh_frame_records(node)[1]}
    saved=json.loads((HERE2/'tail.json').read_bytes())
    check(saved['node']==NODE,'dependency')
    bodies=(HERE2/'tail.bin').read_bytes()
    print('RE-006 #3915',NODE)
    blob=bytearray()
    results=[]
    paths=[]
    for venue in ['perp','spot']:
        obj=build(False,venue,'padding',True)
        check(obj==build(False,venue,'padding',True),'two builds')
        print(venue,'two builds and host tests')
        for name,a,_,_,address in CASES:
            cfg,key=name.split('_')
            if cfg!=venue:
                continue
            row=fdes[a]
            meta=dict(saved['native'][hex(a)],address=address)
            check(read(address,68).hex()==meta['table'],'table VA')
            native=route(read(a,row['end']-a),a,meta,cfg,[])
            item,=[r for r in saved['results'] if r['mode']=='padding' and r['va']==hex(a)]
            raw,rel,_=obj[key]
            off=item['offset']
            check(raw==bodies[off:off+item['size']] and rel==item['rela'],'same journal')
            tab,links=obj[key+'_table']
            check(tab.hex()==item['trace']['table'] and links==item['trace']['links'],'tables')
            rust=route(raw,0,item['trace'],cfg,rel)
            paths.append(dict(va=hex(a),node=native,rust=rust))
            print(hex(a),*[','.join(hex(r['call']) for r in rows) for rows in (native,rust)])
        helper=obj['Inline']
        check(len(helper[0])==140 and len(helper[1])==4,'pair drop')
        for _,_,a in DROPS[venue]:
            row=fdes[a]
            check(row['end']==a+140,'FDE extent')
            item=compare(a,read(a,140),helper,len(blob),True)
            item.update(frame=unwind(obj['Inline_frame'],row,read),venue=venue)
            results.append(item)
        blob.extend(helper[0])
    print('6 target FDEs, 2 distinct source bodies, 96 route controls')
    for name,data in [('cleanup.bin',blob),('cleanup.json',(json.dumps(
            dict(node=NODE,paths=paths,results=results),separators=(',',':'), sort_keys=True)+'\n').encode())]:
        p=HERE2/name
        if args.write:
            p.write_bytes(data)
        check(p.read_bytes()==data,name)


if __name__=='__main__':
    main()
