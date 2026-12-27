"""RE-001. Site/flag repeat throttle on Linux node #115."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
counts = runpy.run_path(str(HERE.parent/'RE-001-node115-foundation-critical-counts/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require, summarize

read,fields,destination = (counts[k] for k in ('read','fields','destination'))
ENTRY,GROW,HASH,TICK = 0x15550f0,0x155b160,0x155bd80,0x154ce40
SITES = {
    0x15449e6: '498b47100fb60040b60184c07507498b4f180fb631',
    0x1544a43: '440fb6c0440fb6ce488d7c24304c89e6415241534157e81251fcff',
    0x1509b81: '4589cd4489c54989f4',
    0x1509bc3: '4488ac2468010000498db42440010000',
    0x1509c37: '4889dae8b1b404000fb64c244880f902750a4c8b742420e91b010000',
    0x1509cd8: '49f7d9496bf1584c8d34324180e001488bbc248000000048897c32b80f284424700f114432a8884c32c0',
    0x1509d18: '48b90000000000c0724048894c32c8c74432d00000000048b9000000000000f03f48894c32e0c74432e80000000048c74432f800000000',
    0x1509d6e: '498d7ec84c8bbc24e80100004c89feff158562fd0489c1884c240f84c97531498d7ee04c89feff156e62fd04498b4ef884c00f84dd02000048898c241001000049c746f800000000',
    0x150a083: '48ffc148c7c0ffffffff480f45c1498946f848b800000000000000804c8bac24e800000049894500',
    0x155b1e8: '488d15910b0000488d742450b9580000004531c0e8ef7bfeff',
}


def check_site(pc, data):
    require(data.hex()==SITES[pc],hex(pc))


def context(im):
    refs = im.relative()
    require(refs[0x64e0008]==TICK and refs[0x64e1140]==GROW,'target edges')
    require(im.location(0x63fddc0,refs)==('base/src/crit_msg.rs',356,19),'call location')
    require(counts['tracking']['entry']['liner']['imports'](im)[0x64df9f8]=='bcmp','import')
    tick = read(im,TICK,im.exact_fde(TICK)[1]-TICK)
    require(len(tick)==416 and digest(tick)=='50a9ed0a92cab96471bc324536348ee05c0b2f219dd9d82e5beaf471be178793',
            'shared time predicate')
    for pc,h in SITES.items():
        owner = 0x1509b70 if pc<0x1544990 else 0x1544990 if pc<GROW else GROW
        require(im.fde(pc)[0]==owner,'caller')
        data = bytearray(read(im,pc,len(h)//2))
        check_site(pc,data)
        data[len(data)//2] ^= 1
        try:
            check_site(pc,data)
        except ValueError:
            continue
        raise ValueError('accepted context change')
    return dict(sites={hex(a):h for a,h in SITES.items()},tick=TICK,tick_sha256=digest(tick))


EXPECTED_VALIDATION_TXT_SHA256 = 'd0cc172164bd848588b6115eb84b21d4da6fd0161dbbcfe043d3cdf3fe60b713'

def validation_txt_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_VALIDATION_TXT_SHA256 else 'validation.txt'


def verify(im,directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt', 'rb').read()):
        raise AssertionError('validation.txt exact mismatch')
    evidence = context(im)
    idx,_ = counts['tracking']['worker']['release']['inputs'](directory)
    lookup, = [n for n,(b,s) in idx.items() if '11rustc_entry17' in n and len(b.data[s])==844]
    b,s = idx[lookup]
    (_,_,_,(cmp_name,_,_)),(_,_,_,(parent,_,_)) = b.operands(s)
    require(cmp_name=='bcmp' and '14reserve_rehash17' in parent,'lookup targets')
    g,h = idx[parent]
    callback, = [key.removeprefix('.text.') for _,k,d,(key,_,_) in g.operands(h)
                 if k==2 and d==-4 and 'reserve_rehash28_' in key]
    growth = read(im,GROW,im.exact_fde(GROW)[1]-GROW)
    require((len(g.data[h]),len(growth))==(1434,1430),'revisit growth')
    negative = dict(symbol=parent,address=GROW,target_size=len(growth),target_body_sha256=digest(growth),
                    source_hex=g.data[h].hex(),relocations=fields(g,h))
    raw,rows = bytearray(),[]
    for a,n,label,edges,changes in [
            (ENTRY,lookup,'entry',[(395,0x64df9f8),(832,0x64e1140)],[28,334,502,568,798]),
            (HASH,callback,'rehash callback',[],[11,18,332,347,389])]:
        b,s = idx[n]
        data = b.data[s]
        end = im.exact_fde(a)[1]
        linked = read(im,a,end-a)
        masks = fields(b,s)
        metrics = compare(data,linked,masks)
        require(metrics['relocation_qualified'],hex(a))
        bindings = []
        for (pos,dest),mask,op in zip(edges,masks,b.operands(s),strict=True):
            require(op[:3]==(pos,9,-4) and destination(a,linked,mask)==dest,'edge')
            bindings.append(dict(symbol=op[3][0],offset=pos,destination=dest))
            broken = bytearray(linked)
            broken[pos] ^= 1
            require(destination(a,broken,mask)!=dest,'redirect')
        if a==HASH:
            require(len(data)==418 and linked==data,'raw callback')
        for pos in changes:
            broken = bytearray(linked)
            broken[pos] ^= 1
            require(not compare(data,broken,masks)['relocation_qualified'],'changed instruction')
        rows.append(dict(start=a,end=end,symbol=n,method='critical repeat '+label,dependency='rust-std',
                         source_offset=len(raw),source_body_sha256=digest(data),
                         target_body_sha256=digest(linked),comparison=metrics,
                         relocations=masks,bindings=bindings,controls=changes))
        raw.extend(data)
    print('Rejected ten site changes, ten instruction changes and two redirects.')
    print('Excluded reserve body 1434 versus 1430. Handler and cadence not counted.')
    print(summarize([r['comparison'] for r in rows]))
    return dict(target_sha256=SHA256,context=evidence,records=rows,negative=negative),raw


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    doc,code = verify(load_image(),args.directory)
    for filename,content in [('records.json',json.dumps(doc,indent=2)+'\n'),('rebuilt.hex',code.hex()+'\n')]:
        path = HERE/filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content,f'changed {filename}')
