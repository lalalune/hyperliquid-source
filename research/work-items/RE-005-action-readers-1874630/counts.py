"""Disambiguate the last count seed in SetOutcomeConstants and its Reserve peer."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
from readers import HERE, ROWS, compare, digest, encode, frame, link, original, require, rust, scope, uw

# Parent, outer call, direct sibling calls, independent option visitor and field.
SITES = [(0x186f980,764,(130,291,399,506,620,726),0x1870ad0,190),
         (0x186c130,1023,(800,893,984),0x1871460,171)]


def extract(base):
    index = defaultdict(list)
    for p in sorted((base/rust.TRIPLE/'release/deps').glob('direct-*.direct.*.o')):
        if p.read_bytes()[:4]!=b'\x7fELF':
            continue
        for name,body,refs in rust.read_object(p)[0]:
            index[name].append((p,body,refs))

    def visitor(a):
        r = ROWS[a]
        (name,path,refs), = [(n,p,f) for n in index if rust.short(n)==r['symbol']
                             for p,b,f in index[n] if b==original(r) and
                             [field for field,_ in f]==r['relocations'] and
                             f[0][1]==('strings',r['refers'][0][1])]
        print(hex(a),name)
        bindings = scope(path)
        return {f['offset']:v for f,(k,v) in refs if k=='symbol' and f['kind']==4 and bindings[v]=={1}}

    rows = []
    for a,o,sites,peer,field in SITES:
        calls = visitor(a)
        symbol = calls[o]
        require('17next_element_seed' in symbol, 'outer call')
        (path,body,refs), = index[symbol]
        inner, = {calls[t] for t in sites}
        require(inner==visitor(peer)[field] and '8visit_u8' in inner
                and refs[0][1]==('symbol',inner), 'inner call')
        bindings = scope(path)
        require(bindings[symbol]==bindings[inner]=={1}, 'scope')
        print(digest(path.read_bytes()),symbol,inner)
        obj = uw.Object(path.read_bytes())
        (i,pos,n), = [(i,pos,n) for names,i,pos,n in obj.functions() if symbol in names]
        require(obj.body(i,pos,n)==(body,((75,4),(140,4),(146,4))), 'body')
        fr = obj.frame(i,pos)
        require(fr['range']==n and fr['lsda'] is None, 'extent')
        sh,begin,end,(cie,_),back = obj._sites[i,pos]
        rows.append(dict(code=body.hex(),fields=[f for f,_ in refs],fde_offset=begin,cie_offset=back,
                         cie=cie.hex(),fde=obj.section(sh)[begin:end].hex(),personality=fr['personality'],lsda=None))
    return rows


def run(rows):
    im = rust.Image(rust.NODE.read_bytes())
    node = uw.Image(im.data,uw.TARGET_NAMES)
    first,second = rows
    b = bytes.fromhex(first['code'])
    fields = first['fields']
    require(len(b)==150 and second['code']==first['code'] and fields==second['fields']
            and [(f['offset'],f['kind']) for f in fields]==[(75,4),(140,2),(146,9)],'shape')
    hits = {h:im.operand(h,75) for h,end in im.ends.items() if 0x1400000<=h<0x2624460 and
            end-h==150 and compare(b,im.body(h),fields)['relocation_qualified']}
    print('candidates',[(hex(a),hex(hits[a])) for a in sorted(hits)])
    require(len(hits)==7,'candidate count')
    prior = json.loads((HERE/'comparison.json').read_bytes())
    require(prior['target_sha256']==rust.SHA, 'target')
    records = {r['start']:r for r in prior['records']}
    results = []
    for row,(a,o,sites,peer,field) in zip(rows,SITES,strict=True):
        r = ROWS[a]
        require(len(original(r))==im.ends[a]-a and all(rust.refers(im,a,f['offset'],ref) is not False
                for f,ref in zip(r['relocations'],r['refers'],strict=True)), 'parent')
        inner = im.operand(peer,field)
        require(records[peer]['resolved'][str(field)]==inner and
                all(im.operand(a,t)==inner for t in sites), 'peer disagreement')
        h, = [start for start,v in hits.items() if v==inner]
        location, = {im.operand(k,t) for k,t in [(0x1871460,398),(0x1870ad0,632)]}
        overflow, = {im.operand(k,t) for k,t in [(0x1871460,404),(0x1870ad0,638)]}
        _,helper = link(im,h,b,fields,{75:inner,140:location,146:overflow},kinds=(2,4,9))
        require(helper['after']['raw_equal'], 'seed mismatch')
        helper['frame'] = frame(node,row,h)
        dest = {int(t):v for t,v in records[a]['resolved'].items()} if a in records else {}
        require(o not in dest,'already placed')
        dest[o] = h
        _,parent = link(im,a,original(r),r['relocations'],dest,kinds=(2,4,9))
        print(hex(a),o,hex(h),hex(inner),helper['before']['raw_equal_bytes'],
              helper['after']['raw_equal_bytes'],parent['after']['raw_equal_bytes'],len(original(r)))
        results.append(dict(seed=helper,caller=parent))
    require(results[0]['seed']['start']!=results[1]['seed']['start'],'alias')
    return dict(target_sha256=rust.SHA,candidates=hits,records=results)


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects',type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    path = HERE/'counts.json'
    if args.objects:
        rows = extract(args.objects)
        fresh = run(rows)
        if args.write:
            path.write_bytes(encode(dict(rows=rows,comparison=fresh)))
    saved = json.loads(path.read_bytes())
    result = encode(run(saved['rows']))
    require(result==encode(saved['comparison']), 'drift')
    if args.objects:
        require(encode(fresh)==result, 'build drift')
    print(path.name,digest(path.read_bytes()))
