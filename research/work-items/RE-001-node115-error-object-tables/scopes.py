"""Check four Error-table exclusions and the LtHash serializer to updated eight-way candidate sets."""
import csv
import gzip
from collections import Counter
from tables import HERE, Path, hashlib, json, sys
import inventory as inv

inv.BASE='83107a56f1742b32e30729f5522b424c4bab6e9c'


def read_bound(path,expected):
    raw=path.read_bytes()
    if not (hashlib.sha256(raw).hexdigest()==expected):
        raise AssertionError()
    data=json.loads(raw)
    if not (data['sha256']==inv.SHA):
        raise AssertionError()
    return data


def reconcile():
    img=inv.Image(inv.TARGET.read_bytes())
    ends=dict(inv.load_fdes(img.data))
    mapped,entries,literals=inv.mapping(img,ends)
    reg,outside=inv.registry(img,ends)
    edges,inc,locations,paths,strings,slots,used,missing,indirect,shape,strict=inv.graph(img,ends,literals)
    survey=read_bound(HERE/'tables.json','000a51b4784a905465fe565cbd35991852b31e77c6ee8ebcade011ec9760a5a4')
    extra=set()
    for group in survey['groups'].values():
        for primary,second,_,_,_ in group:
            p,u=int(primary,16),int(second,16)
            if not (img.relative[p+40]==u):
                raise AssertionError()
            for start,pc,kind in survey['parents'].get(primary,[]):
                a=int(start,16)
                for off in (0,24):
                    if u+off in img.relative:
                        dst=img.relative[u+off]
                        if not (dst==img.relative[p+(32 if off else 0)]):
                            raise AssertionError()
                        extra.add((a,int(pc,16),p,u+off,dst))
                        edges[a].add((int(pc,16),'upcast',dst,u+off))
                        used.add(u+off)
                        if dst!=a:
                            inc[dst].add(a)
    if not ((0x5bd74a0,0x5bd784a,0x64bebe8,0x64bebc8,0x5bd79f0) in extra):
        raise AssertionError()
    for packet,digest in [
            (inv.HERE.parent/'RE-001-node115-abci-leaf-visitors','0abaa8d0402e1a7bae8c12479e7efde9eac25af9d695b48509f74ba29ccef005'),
            (HERE.parent/'RE-001-node115-abci-buffered-leaves','f188a66177b804d4e4575526b8b05fb74c8e02a32996451f2a41eebcc5153acd')]:
        rows=read_bound(packet/'census.json',digest)['records']
        for r in rows:
            a=r['start']
            if r['symbol']!='empty' and a not in (0x141b1e0,0x4305850,0x43087c0):
                continue
            if a in reg:
                if not (reg[a]['component']=='abci' and r['end']==ends[a]):
                    raise AssertionError()
                continue
            if not (a not in reg and ends[a]==r['end'] and inc[a]):
                raise AssertionError()
            pos=img.offset(a)
            if not (hashlib.sha256(img.data[pos:pos+ends[a]-a]).hexdigest()==r['target_body_sha256']):
                raise AssertionError()
            if not (a in (0x4305850,0x141b1e0)):
                raise AssertionError()
            key='node115-abci-buffered-leaf-4305850' if a==0x4305850 else packet.name+'/'+hex(a)
            reg[a]=dict(id=key,component='abci',raw_equal=not r['raw_diff'],
                        relocation_qualified=bool(r['relocations']))
    # The serializer participates in the ABCI mapped set. Its parent has
    # an existing EVM allocation. Keep that comparison with its owner.
    addr=0x36c5b50
    packet=HERE.parent/'RE-001-node115-abci-lthash-rmp'
    serializer=read_bound(packet/'census.json','6abee3b769f7654338d3ddb2301374dcf031d04dc0899ecdc5e4b05fdfa636e2')['records'][0]
    if not (addr in ends and serializer['start']==addr and serializer['end']==ends[addr]):
        raise AssertionError()
    if not ('abci' in entries[addr] and addr not in reg and inc[addr]=={0x38c20b0}):
        raise AssertionError()
    if not (reg[0x38c20b0]['component']=='evm' and reg[0x422f030]['component']=='storage'):
        raise AssertionError()
    if not ((0x422f172,'call',0x38c20b0,0) in edges[0x422f030]):
        raise AssertionError()
    if not (sorted(pc for pc,k,dst,slot in edges[0x38c20b0] if dst==addr and k=='call')==[
        0x38c2155,0x38c219a,0x38c21d9]):
        raise AssertionError()
    reg[addr]=dict(id='node115-abci-lthash-rmp-36c5b50',component='abci',
                   raw_equal=False,relocation_qualified=True)
    packet=HERE.parent/'RE-001-node115-checkpoint-removals'
    removals=read_bound(packet/'census.json','257952a966bdd6bfa9177c58e556d22cab52d3faedd0a6b5d9522a0b306bc316')['records']
    if not ([r['start'] for r in removals]==[0x3c27a20,0x3c27ba0]):
        raise AssertionError()
    for r in removals:
        a=r['start']
        if not ('abci' in entries[a] and ends[a]==r['end']):
            raise AssertionError()
        if not (inc[a]=={src for src,pc in r['callers']}):
            raise AssertionError()
        if not (all((pc,'call',a,0) in edges[src] for src,pc in r['callers'])):
            raise AssertionError()
        for off,name,dest,adapter in r['bindings']:
            dst=int(dest,16)
            if adapter:
                if not ((a+off-1,'call',dst,0) in edges[a]):
                    raise AssertionError()
            else:
                if not ((a+off-2,'branch_slot',0x635de30,dst) in edges[a]):
                    raise AssertionError()
        if a in reg:
            if not (reg[a]['component']=='abci'):
                raise AssertionError()
            continue
        reg[a]=dict(id='node115-abci-checkpoint-removal-'+hex(a)[2:],component='abci',
                    raw_equal=False,relocation_qualified=True)
    for a in (0x3d48700,0x3d48970):
        if not (reg[a]['component']=='evm'):
            raise AssertionError()
    for a in (0x3c29370,0x3c29090,0x3d4c6a0):
        if not (reg[a]['component']=='storage'):
            raise AssertionError()
    deletion=HERE.parent/'RE-001-node115-account-table-delete'
    deleted,=read_bound(deletion/'census.json','0799a50b680f912a8f56854b38029fffc5e1b02627396e47e0e5555d67eaa30b')['records']
    a=deleted['start']
    if not (a==0x3d4c310 and a not in reg and ends[a]==deleted['end']):
        raise AssertionError()
    if not (inc[a]=={0x3c27ba0} and 'storage' in mapped[a]):
        raise AssertionError()
    if not ((0x3c27ce8,'call',a,0) in edges[0x3c27ba0]):
        raise AssertionError()
    if not ((0x3d4c347,'call',0x3d48020,0) in edges[a]):
        raise AssertionError()
    reg[a]=dict(id='node115-storage-account-delete-3d4c310',component='storage',
                raw_equal=False,relocation_qualified=True)
    frames=HERE.parent/'RE-001-node115-metric-frames'
    writers=read_bound(frames/'census.json','6dfcbc9ed5b89ccdaf741c8e2599f68130167f5af78a7d631d1d7fd57afabfff')['records']
    if not ([r['start'] for r in writers]==[0x14c3370,0x14c34f0,0x14c3670]):
        raise AssertionError()
    if not (shape[0x14c3370]==shape[0x14c3670]!=shape[0x14c34f0]):
        raise AssertionError()
    if not (len({strict[r['start']] for r in writers})==3):
        raise AssertionError()
    for r in writers:
        a,src,ser=r['start'],r['caller'],r['serializer']['start']
        if not (a not in reg and ends[a]==r['end'] and 'foundation' in mapped[a]):
            raise AssertionError()
        if not (inc[a]=={src} and inc[ser]=={a}):
            raise AssertionError()
        if not ((r['site'],'call',a,0) in edges[src]):
            raise AssertionError()
        if not ((a+81,'call',ser,0) in edges[a] and (a+253,'call',0x14c37f0,0) in edges[a]):
            raise AssertionError()
        if not (reg[ser]['component']==reg[0x14c37f0]['component']=='foundation'):
            raise AssertionError()
        reg[a]=dict(id='node115-foundation-metric-frame-'+hex(a)[2:],component='foundation',
                    raw_equal=False,relocation_qualified=True)
    inputs=HERE.parent/'RE-001-node115-liner-inputs'
    lines=read_bound(inputs/'census.json','a9691e113eee2ee09dfd5456bb0a89d616440384b73b33b62a49dc278bef0177')
    if not (len(inc[0x14c37f0])==96):
        raise AssertionError()
    for r in lines['records']:
        a=r['start']
        if not (a not in reg and ends[a]==r['end'] and 'foundation' in mapped[a]):
            raise AssertionError()
        if not (inc[a]=={src for src,b,pc,via,raw in r['callers']}):
            raise AssertionError()
        for src,b,pc,via,raw in r['callers']:
            if not ((pc,'branch_slot',a,via) in edges[src] and ends[src]==b):
                raise AssertionError()
        if not (a in inc[0x14c37f0]):
            raise AssertionError()
        if not (any(dst==0x14c37f0 and k=='call' for pc,k,dst,slot in edges[a])):
            raise AssertionError()
        reg[a]=dict(id='node115-liner-input-'+hex(a)[2:],component='foundation',
                    raw_equal=False,relocation_qualified=True)
    replay=HERE.parent/'RE-001-node115-consensus-replay-writers'
    logs=read_bound(replay/'census.json','dcb9bfde89dba0609659c53fe3e2f11aadf977cf0328c287b4c2bc5415939a12')
    if not ({r['start'] for r in logs['records']}==inc[0x1546380]=={0x54283f0,0x54284b0}):
        raise AssertionError()
    for r in logs['records']:
        a=r['start']
        parent,pc,via,_=r['caller']
        if not (parent==0x2af77f0 and (pc,'branch_slot',a,via) in edges[parent]):
            raise AssertionError()
        if not (a not in reg and ends[a]==r['end'] and inc[a]=={parent}):
            raise AssertionError()
        if not ('consensus' in paths[parent]):
            raise AssertionError()
        enc=r['encoder']['start']
        if not (reg[enc]['component']=='transport' and inc[enc]=={a}):
            raise AssertionError()
        if not ((enc+48,'call',r['encoder']['child'],0) in edges[enc]):
            raise AssertionError()
        reg[a]=dict(id='node115-consensus-replay-writer-'+hex(a)[2:],component='consensus',
                    raw_equal=False,relocation_qualified=True)
    corrections={0x14cace0:'storage',0x16d4180:'storage',0x2a00bb0:'storage',0x5bd79f0:'foundation'}
    for a,owner in corrections.items():
        if owner=='storage':
            # The later catalogue reflects the earlier shard retagging.
            if not (reg[a].get('dependency')=='vendored-crates'):
                raise AssertionError()
            continue
        if not (reg[a]['component']==owner and reg[a]['dependency']=='rust-core'):
            raise AssertionError()
    # Replayed comparisons outside the registry. Keep these separate from
    # the registered rows, including the two different kinds of raw output.
    placed = {}
    for start,packet,pin in [
        (0x2cd8370,'RE-012-node115-whole-node-runtime-proof','5efe19be7285de624fae3f429a53b6ba905a7034b0f98db6a6daba617634e6cd'),
        (0x36c6100,'RE-002-node115-dep-vendored-crates-blake3-proof','af7005a99fff97b3fd54f4369de65c7ea76b4afe8ba61edee539194b7b0ed094')]:
        if not (start not in reg):
            raise AssertionError()
        log=inv.pinned('research/work-items/'+packet+'/offline.txt')
        if not (hashlib.sha256(log).hexdigest()==pin and inv.SHA in log.decode().splitlines()[0]):
            raise AssertionError()
        off=img.offset(start)
        body=img.data[off:off+ends[start]-start]
        if start==0x2cd8370:
            if not (len(body)==63 and ('0x2cd8370 63 equal '+body.hex()+' +0x33/type4->0x2ae1690') in log.decode().splitlines()):
                raise AssertionError()
            if not ((0x2cd83a2,'call',0x2ae1690,0) in edges[start]):
                raise AssertionError()
            if not ((0x2cef8f7,'lea',start,0) in edges[0x2cef8f0]):
                raise AssertionError()
        else:
            if not (len(body)==398 and ('linked '+hashlib.sha256(body).hexdigest()+' 398') in log.decode()):
                raise AssertionError()
            if not ((0x3c27b09,'call',start,0) in edges[0x3c27a20]):
                raise AssertionError()
            if not ((0x36c6219,'branch_slot',0x1609f60,0x64e1978) in edges[start]):
                raise AssertionError()
        placed[start]=packet
    labels,why=inv.classify(ends,reg,entries,paths,locations,inc,slots,used)
    def inventory(path):
        for row in csv.DictReader(inv.pinned('research/work-items/'+path+'/inventory.tsv').decode().splitlines(),delimiter='\t'):
            a=int(row['start'],16)
            if not (ends[a]==int(row['end'],16)):
                raise AssertionError()
            yield a,row
    codec={a for a,r in inventory('RE-005-node115-serialization-codec-closure') if r['owner']=='serialization'}
    constants={a for a in ends if 'constants' in entries[a]}
    if not (0x24e8860 not in codec and reg[0x24e8860]["dependency"]=="vendored-crates"):
        raise AssertionError()
    if not (len(codec)==192 and len(constants)==44 and not codec & constants):
        raise AssertionError()
    consensus={a:r['class'] for a,r in inventory('RE-008-node115-consensus-owned-inventory')}
    scopes={c:set() for c in inv.LANE}
    scopes.update(serialization=codec,constants=constants)
    reasons={a:'codec' for a in codec}|{a:'C3' for a in constants}
    for a in ends:
        if a in reasons:
            continue
        label=labels.get(a)
        if a in consensus and a not in reg and consensus[a] in ('source-path','type-strings'):
            reasons[a]=consensus[a]
            scopes['consensus'].add(a)
        elif label in scopes and label not in ('serialization','constants') and (
                why[a] in ('registry','entry') or (why[a]=='location' and label in mapped[a] and inc[a])):
            scopes[label].add(a)
            reasons[a]=why[a]
    if not (reasons[0x141b1e0]=='registry'):
        raise AssertionError()
    reasons[0x141b1e0]='supplemental'
    if not (placed.keys() <= reasons.keys() and 0x2cd8370 in scopes['node-runtime'] and 0x36c6100 in scopes['abci']):
        raise AssertionError()
    if not (sum(map(len,scopes.values()))==len(reasons) and not corrections.keys() & reasons.keys()):
        raise AssertionError()
    summary=dict(target=inv.SHA,snapshot=inv.BASE,corrections={hex(a):[c,reg[a]['id']] for a,c in corrections.items()},
                 outside_fde=outside,upcasts=[[hex(v) for v in row] for row in sorted(extra)],components={})
    lines=['start\tend\tmember\tbasis\tcomparison\twindow\tshape\twith_targets\tcaller_site\tlocation\tindirect_sites\tunresolved_branches\tunused_slots']
    for c in inv.LANE:
        members=scopes[c]
        results=Counter()
        for a in sorted(members):
            w=reg.get(a,{})
            state='placed' if a in placed else inv.status(w)
            results[state]+=1
            src=min(inc[a],default=None)
            witness='-'
            if src is not None:
                pc,k,_,slot=min(edge for edge in edges[src] if edge[2]==a)
                witness=f'{src:x}/{pc:x}/{k}/{slot:x}'
            loc=','.join(f'{pc:x}/{p:x}' for pc,p,path in sorted(locations[a])) or '-'
            lines.append('\t'.join([hex(a),hex(ends[a]),c,reasons[a],state,w.get('id',placed.get(a,'-')),hex(shape[a]),
                          hex(strict[a]),witness,loc,str(indirect[a]),str(missing[a]),str(len(slots[a]-used))]))
        summary['components'][c]=dict(intervals=len(members),bytes=sum(ends[a]-a for a in members),
                       states=results,basis=Counter(reasons[a] for a in members),
                       shapes=len({shape[a] for a in members}),with_targets=len({strict[a] for a in members}),
                       outside_registry_scope=[hex(a) for a,w in sorted(reg.items()) if a not in members
                                             and w['component']==c and not w.get('dependency')])
        print(c,len(members),sorted(results.items()))
    return summary,('\n'.join(lines)+'\n').encode()


if __name__=='__main__':
    summary,raw=reconcile()
    summary['members_sha256']=hashlib.sha256(raw).hexdigest()
    path=HERE/'scopes.json'
    tab=HERE/'members.tsv.gzip'
    if sys.argv[1:]==['--write']:
        path.write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n')
        tab.write_bytes(gzip.compress(raw,mtime=0))
    else:
        if not (json.loads(path.read_bytes())==summary and gzip.decompress(tab.read_bytes())==raw):
            raise AssertionError()
