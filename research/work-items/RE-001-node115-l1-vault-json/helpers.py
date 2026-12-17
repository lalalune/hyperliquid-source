"""Check the functions named by both reader objects in the same build."""
from collections import Counter
from readers import symbols, HERE, ROOT, WORK, find, refs, section, sha, save, own, check, json, compare, extract


def audit(folder, im, doc):
    found,defs = find(folder)
    bodies = {}
    lines = ['reader\toperand\ttarget\tbytes\tresult\tlength\traw_equal\toutside_equal\toutside\tsha256\tsymbol']
    for r in doc['records']:
        a = r['start']
        o,s,_ = found[a]
        seen = set()
        for rel,(_,y) in zip(r['relocations'],refs(o,section(o,s)),strict=True):
            i = rel['offset']
            address, = [v for v,sites in r['sites'].items() if i in sites]
            d = r['destinations'][address]
            if 'function' not in d or address in seen:
                continue
            seen.add(address)
            v = int(d['function'],16)
            size = int(d['end'],16)-v
            obj = o
            if y['st_shndx']=='SHN_UNDEF':
                candidates = defs.get(y.name,[])
                if len(candidates)==1:
                    (obj,y,_), = candidates
            if y['st_info']['type']=='STT_SECTION':
                y, = [z for z in symbols(obj).iter_symbols()
                      if z['st_shndx']==y['st_shndx'] and z['st_info']['type']=='STT_FUNC' and z['st_size']]
            values = [hex(a),i,hex(v),size]
            if y['st_info']['type']!='STT_FUNC' or not y['st_size']:
                values += ['unresolved','-','-','-','-','-']
            else:
                b,masks = extract(obj,y)
                record = dict(symbol=y.name,source_hex=b.hex(),relocations=masks)
                check(bodies.setdefault(hex(v),record)==record,hex(v))
                if len(b)!=size:
                    values += ['extent',len(b),'-','-','-',sha(b)]
                else:
                    off = im.offset(v)
                    t = im.data[off:off+size]
                    x = compare(b,t,masks)
                    values += ['raw' if b==t else 'reloc' if x['relocation_qualified'] else 'different',
                               len(b),x['raw_equal_bytes'],x['equal_non_relocation_bytes'],
                               x['non_relocation_bytes'],sha(b)]
            lines.append('\t'.join(map(str,values+[rel['symbol']])))
    return lines,bodies


if __name__=='__main__':
    doc = json.loads((HERE/'comparison.json').read_text())
    im = own.Image(own.TARGET.read_bytes())
    check(sha(im.data)==doc['sha256']==own.SHA,'node')
    first,second = [ROOT/(WORK/(run+'.path')).read_text().strip() for run in ('first','second')]
    rows,bodies = audit(first/'build/release/deps',im,doc)
    check((rows,bodies)==audit(second/'build/release/deps',im,doc),'repeat')
    print(own.SHA,len(rows)-1,Counter(line.split('\t')[4] for line in rows[1:]))
    print('unique',Counter({r.split('\t')[2]:r.split('\t')[4] for r in rows[1:]}.values()))
    save('helpers.json',(json.dumps(dict(sha256=own.SHA,bodies=bodies),sort_keys=True)+'\n').encode())
    save('helpers.tsv', ('\n'.join(rows)+'\n').encode())
