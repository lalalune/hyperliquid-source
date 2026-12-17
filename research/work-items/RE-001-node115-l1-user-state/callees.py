"""Compare each of the distinct object callees to both sets of #115 destinations."""
from states import (HERE, WORK, ROOT, find, stable, canonical, own, check, sha, save,
                    extract, compare, resolve, section, refs, symbols, json)


def audit(folder,im,records):
    (o,s,_),defs = find(folder)
    rows = ['writer\toperand\ttarget\tend\tsize\tobject_size\tresult\traw_equal\toutside_equal\toutside\tsymbol']
    bodies = {}
    for row in records:
        seen = set()
        for r,(_,y) in zip(row['relocations'],refs(o,section(o,s)),strict=True):
            i = r['offset']
            addr, = [a for a,offsets in row['sites'].items() if i in offsets]
            d = row['destinations'][addr]
            if addr in seen or 'function' not in d:
                continue
            seen.add(addr)
            a,end = int(d['function'],16),int(d['end'],16)
            desc = [hex(row['start']),i,hex(a),hex(end),end-a]
            if y['st_shndx']=='SHN_UNDEF' and y.name not in defs:
                result = ['-','absent','-','-','-']
            else:
                obj,fn = resolve(o,y,defs)
                if fn['st_info']['type']=='STT_SECTION':
                    fn, = [z for z in symbols(obj).iter_symbols() if z['st_shndx']==fn['st_shndx']
                           and z['st_info']['type']=='STT_FUNC' and z['st_size']]
                b,masks = extract(obj,fn)
                item = dict(symbol=stable(fn.name),source_hex=b.hex(),relocations=canonical(masks))
                check(bodies.setdefault(hex(a),item)==item,a)
                result = [len(b),'extent','-','-','-']
                if len(b)==end-a:
                    off = im.offset(a)
                    t = im.data[off:off+len(b)]
                    x = compare(b,t,masks)
                    result = [len(b),'raw' if b==t else 'reloc' if x['relocation_qualified'] else 'different',
                              x['raw_equal_bytes'],x['equal_non_relocation_bytes'],x['non_relocation_bytes']]
            rows.append('\t'.join(map(str,desc+result+[r['symbol']])))
        check(len(seen)==8,'bindings')
    return rows,bodies


if __name__=='__main__':
    im = own.Image(own.TARGET.read_bytes())
    doc = json.loads((HERE/'comparison.json').read_text())
    check(sha(im.data)==doc['sha256']==own.SHA,'node')
    first,second = [ROOT/(WORK/(run+'.path')).read_text().strip() for run in ('first','second')]
    rows,bodies = audit(first/'build/release/deps',im,doc['records'])
    check((rows,bodies)==audit(second/'build/release/deps',im,doc['records']),'repeat')
    print(own.SHA,len(rows)-1,len(bodies))
    save('callees.json',(json.dumps(dict(sha256=own.SHA,bodies=bodies),sort_keys=True)+'\n').encode())
    save('callees.tsv', ('\n'.join(rows)+'\n').encode())
