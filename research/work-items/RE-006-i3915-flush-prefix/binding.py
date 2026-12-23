"""RE-006 #3915. Require the matching input drop on both actual iterator edges."""
from vector import (argparse, build, check, compare, digest, dispatch, eh_frame_records,
                    ELFFile, HERE2, io, json, link, NODE, place, reject, ROOT, switch,
                    unwind, call_ranges)
from replay import CASES, check_frame, decode
import struct


def payloads(rows):
    hits = [(p,t) for p,k,b,t in rows if '..Owned' in t and (k,b)==(4,-4)]
    check([p for p,t in hits]==[452,478] and hits[0][1]!=hits[1][1],'separate wrappers')
    return hits[0][1],hits[1][1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--variant',action='store_true')
    args = parser.parse_args()
    stem = 'variant' if args.variant else 'binding'
    units = 4 if args.variant else 6
    node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(digest(node)==NODE,'node')
    print('RE-006 #3915',NODE)
    image = ELFFile(io.BytesIO(node))
    def read(a,n):
        p, = image.address_offsets(a,n)
        return node[p:p+n]
    fdes = {r['start']:r for r in eh_frame_records(node)[1]}
    previous = json.loads((HERE2/'vector.json').read_bytes())
    check(previous['node']==NODE,'previous build')
    blob = bytearray()
    records = []
    for cfg,vec,it,entry,incoming,table in [
            ('perp',0x59480c0,0x594c310,0x5b118c0,0x5947550,0x937188),
            ('spot',0x594a240,0x594d4d0,0x5b13310,0x5948db0,0x9371a8)]:
        for wrapped in (['recursive','variant'] if args.variant else [False,True]):
            obj = build(cfg,units,wrapped)
            check(obj==build(cfg,units,wrapped),'two builds')
            print(cfg,'wrapped',wrapped,'two builds and host tests')
            iter_offsets = [0x86b,0xa0c] if cfg=='perp' else [0xb5b,0xc36]
            i = link(obj['high'][1],iter_offsets,'vec..into_iter..IntoIter')
            live = link(obj[i][1],[65,144],'batch..Incoming$GT$17')
            exposed = obj['expose_input'][1][0][3]
            check(live!=exposed and len(obj[exposed][0])==1091,'separate symbol')
            def record(role,key,a):
                raw,rels,parts,tab = obj[key]
                row = fdes[a]
                original = read(a,row['end']-a)
                item = compare(a,original,(raw,rels,None),len(blob))
                item.update(role=role,symbol=key,cfg=cfg,wrapped=wrapped,fde=row,
                            object_unwind=[x.hex() for x in parts])
                if tab:
                    item.update(data=tab[0].hex(),links=tab[1])
                records.append(item)
                blob.extend(raw)
                return item,original
            if wrapped=='recursive':
                detailed,event = payloads(obj[live][1])
                local = link(obj[detailed][1],[50,99],'batch..Node$GT$17')
                item,original = record('self_control',local,0x5953470)
                raw,rels,parts,_ = obj[local]
                reject(place,raw,rels,0x5953470,original,entry,table,incoming)
                fields = {q for p,k,b,t in rels for q in range(p,p+4)}
                item['outside'] = sorted(set(item['unequal_common_offsets'])-fields)
                check(len(raw)==297 and item['outside']==list(range(97,101))+list(range(209,213)),
                      'cannot redirect local calls')
                ins = decode(raw,0)
                check(all(ins[p].bytes[0]==0xe8 and ins[p].operands[0].imm==0
                          for p in (96,208)), 'self calls')
                print('recursive control differs outside RELA',item['outside'])
                continue
            if not wrapped:
                check(len(obj[live][0])==1483,'unwrapped')
                record('control',live,incoming)
                records[-1]['iterator_rela'] = obj[i][1]
                continue
            v = link(obj['high'][1],[0xa32 if cfg=='perp' else 0xca1],'Vec$LT$batch..Entry')
            e = link(obj[v][1],[49,145],'batch..Entry$GT$17')
            check(link(obj[live][1],[421,1040],'batch..Entry$GT$17')==e,'one entry symbol')
            reject(link,obj[live][1],[292],'batch..Entry$GT$17')
            detailed,event = payloads(obj[live][1])
            destinations = {detailed:0x59545c0,event:0x5955290}
            for name,a,_,_,address in CASES:
                if not name.startswith(cfg):
                    continue
                key = name.split('_')[1]
                raw,rels,parts,tab = obj[key]
                item,original = record('journal',key,a)
                check(link(rels,iter_offsets,'vec..into_iter..IntoIter')==i,'same iterator')
                check({t for p,k,b,t in rels if '..Owned' in t and (k,b)==(4,-4)}
                      ==set(destinations),'same payloads')
                item['native'] = dispatch(original,a,(read(address,68),[]),address,[],cfg,vec,it)
                item['rust'] = dispatch(raw,0,tab,None,rels,cfg,v,i,event)
                reject(dispatch,raw,0,tab,None,rels,cfg,v,i,detailed)
            for role,key,a in [('vector',v,vec),('entry',e,entry),('iterator',i,it),
                               ('input',live,incoming)]:
                raw,rels,parts,tab = obj[key]
                item,original = record(role,key,a)
                ref = 'exposed' if role=='input' else role
                old, = [x for x in previous['results'] if x['role']==ref and x['cfg']==cfg]
                check(item['sha256']==old['sha256'] and item['target_hash']==old['target_hash'],
                      'code changed')
                item.update(place(raw,rels,a,original,entry,table,incoming,destinations))
                if role=='input':
                    reject(place,raw,rels,a,original,entry,table,incoming,
                           {event:0x59545c0,detailed:0x5955290})
                    label = tab[1][0][3]
                    check(label.endswith(':.text.'+key),'switch section identity')
                    item['switch'] = switch(tab,label,a,table,read)
                    reject(switch,tab,exposed,a,table,read)
                if role!='entry':
                    item['ranges'] = call_ranges(parts,role,raw)
                if role=='iterator' and not args.variant:
                    reject(check_frame,parts,fdes[a],read)
                    cie,fr,lsda = parts
                    check(len(fr)==88 and fr[-4:]==bytes(4) and fr[:4]==struct.pack('<I',84),'CFI')
                    parts = cie,struct.pack('<I',80)+fr[4:-4],lsda
                    print('iterator FDE gap 88 vs 84, recheck without four CFI no-ops')
                item['frame'] = unwind(parts,fdes[a],read)
            if args.variant:
                node_drop = link(obj[detailed][1],[50,99],'batch..Node$GT$17')
                child = link(obj[node_drop][1],[97,209],'batch..Child$GT$17')
                tree = link(obj[event][1],[92,111,221],'btree..map..BTreeMap')
                for role,key,a in [('nested',detailed,0x59545c0),('event',event,0x5955290),
                                   ('root',node_drop,0x5953470),('recursive',child,0x5b1e430)]:
                    raw,rels,parts,_ = obj[key]
                    item,original = record(role,key,a)
                    item.update(place(raw,rels,a,original,entry,table,incoming,
                                      {node_drop:0x5953470,tree:0x5242f10,child:0x5b1e430}))
                    if role=='recursive':
                        for base,code in [(0,raw),(a,original)]:
                            ins = decode(code,base)
                            calls = [pc for pc,x in ins.items() if x.mnemonic=='call'
                                     and x.bytes[0]==0xe8 and x.operands[0].imm==base]
                            check(calls==[0x60,0xd0],'local recursion')
                    else:
                        reject(place,raw,rels,a,original,entry,table,incoming,
                               {node_drop:0x5242f10,tree:0x5953470,child:0x5953470})
                    broken = bytearray(raw)
                    broken[0] ^= 1
                    reject(place,broken,rels,a,original,entry,table,incoming,
                           {node_drop:0x5953470,tree:0x5242f10,child:0x5b1e430})
                    cie,fr,lsda = parts
                    reject(check_frame,(cie,fr,bytes([lsda[0]^1])+lsda[1:]),fdes[a],read)
                    item['frame'] = unwind(parts,fdes[a],read)
                continue
            nested,_ = record('nested',detailed,0x59545c0)
            ev,_ = record('event',event,0x5955290)
            check((nested['size'],nested['raw_equal'],ev['size'],ev['target_size'])==
                  (189,118,238,239),'payload bodies')
            fields = {q for p,k,b,t in nested['rela'] for q in range(p,p+4)}
            nested['outside'] = sorted(set(nested['unequal_common_offsets'])-fields)
            check(nested['outside'],'nested residue')
            print('nested differences outside RELA',len(nested['outside']))
    if args.variant:
        placed = [r for r in records if 'placed_hash' in r]
        unique = {}
        for r in placed:
            key = r['va']
            previous = unique.setdefault(key,r)
            check(all(previous[k]==r[k] for k in
                      ['sha256','placed_hash','destinations']) and
                  all(previous['frame'][k]==r['frame'][k] for k in
                      ['placed_cie','placed_fde','lsda']), 'shared target')
        for rows in [placed,list(unique.values())]:
            print(len(rows),'placements',sum(len(r['rela']) for r in rows),'fields',
                  sum(r['raw_equal'] for r in rows),'raw of',sum(r['size'] for r in rows))
        check(len(records)==22 and len(placed)==16 and len(unique)==12,'denominator')
    print(len(records),'comparisons,',len(blob),'Rust bytes')
    data = json.dumps(dict(node=NODE,results=records),separators=(',',':'))+'\n'
    for name,raw in [(stem+'.bin',blob),(stem+'.json',data.encode())]:
        path = HERE2/name
        if args.write:
            path.write_bytes(raw)
        check(path.read_bytes()==raw,name)


if __name__=='__main__':
    main()
