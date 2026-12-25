"""All four links preserve the exterior-derived 22-method order, modulo the hidden names."""
from capture import *
from collections import Counter


def table(sources):
    keys={}
    for name,r in sources.items():
        if r['role']!='9visit_seq':
            continue
        check(('9SeqAccess' in name)!=('15SeqDeserializer' in name),'typed role')
        kind='a'if '9SeqAccess' in name else 'c'
        if '3KeyKh' in name:
            if kind=='c':
                continue
            key='k'+re.search(r'3KeyKh(\d)_',name)[1]
        else:
            shape=re.search(r'(Byte|Hr)VisitorKj(40|80|100)_Kj(1|2|4)_',name)
            check(shape and int(shape[2],16)==64*int(shape[3]),'ruint limbs')
            key=('b' if shape[1]=='Byte'else'h')+str(int(shape[2],16))+kind
        check(key not in keys,'unique')
        keys[key]=name
    check(len(keys)==22,'22 inputs')
    return keys


def fill(order,template):
    subs={'b256?':iter('ca' if order[0]=='1' else 'ac'),
          'h256?':iter('ca' if order[1]=='1' else 'ac')}
    return [k[:-1]+next(subs[k]) if k in subs else k for k in template]


def generate(base,obj,keys,labels):
    for order in ('00','01','10','11'):
        names=[keys[k]for k in fill(order,labels)]
        check(len(set(names))==22,'permutation')
        (base/('rank'+order)).write_text('\n'.join(names)+'\n')


def inspect(sources,keys,link,labels):
    names,get,frames,tool=load(link)
    reverse={v:k for k,v in keys.items()}
    entries=[]
    for tag in labels:
        name=keys[tag]
        r=sources[name]
        p,n=names[name]
        code=get(p,n)
        check(mask(code,r['fields'])==r['raw'] and n==len(r['raw']),'shape')
        refs=[p+k+4+unpack_from('<i',code,k)[0]for k in r['fields']]
        check(frames[p]['address_range']==n,'FDE')
        entries.append(dict(label=tag,p=p,n=n,refs=refs,cfi=cfi(frames[p]),
                            raw=sha(code),unlinked=sha(r['raw'])))
    check(all(a['p']+((a['n']+15)&~15)==b['p']for a,b in zip(entries,entries[1:])),'contiguous')
    for col in range(1,5):
        check(len({r['refs'][col] for r in entries})==1,'one common reference')
    roots={}
    for name,r in sources.items():
        if r['role']!='9any_inner' or len(r['raw'])<1800:
            continue
        p,n=names[name]
        code=get(p,n)
        check(mask(code,r['fields'])==r['raw'] and n==len(r['raw']),'reader')
        edges=[]
        for k,(kind,add,dst)in r['fields'].items():
            if not '9visit_seq'in dst:
                continue
            target=p+k+4+unpack_from('<i',code,k)[0]
            check(kind==4 and add==-4 and code[k-1]==232 and target==names[dst][0],'PLT32 resolution')
            edges.append([k,target,reverse[dst]])
        check(len(edges)==2 and edges[0][2][-1]=='a' and edges[1][2][-1]=='c','typed edges')
        roots[str(n)]=dict(p=p,edges=edges,raw=sha(code),unlinked=sha(r['raw']))
    check(len(roots)==6,'reader count')
    return dict(compiler=tool,methods=entries,readers=roots)


def keys_in_pie(path):
    text=subprocess.check_output(['nm','-S','-C',path],text=True)
    return [[int(row.split()[0],16),int(row.split()[1],16),row.split(maxsplit=3)[3]]
            for row in text.splitlines() if 'storage_visitors::Key<' in row and 'visit_seq::<' in row]


def capture_layout(base,obj,keys,labels):
    result={'units':{key:[obj[k]['unit'],obj[k]['index'],k]for key,k in keys.items()},
            'controls':{},'links':{}}
    for name in ('full','slots','retained'):
        rows=keys_in_pie(base/(name+'.pie'))
        check(len(rows)==20,'identifier forms')
        result['controls'][name]=rows
        print(name,sorted(Counter(r[1]for r in rows).items()))
    for order in ('00','01','10','11'):
        report=inspect(obj,keys,base/('rank'+order+'.pie'),fill(order,labels))
        result['links'][order]=report
        print(order,' '.join('%s@+%x'%(r['label'],r['p']-report['methods'][0]['p'])for r in report['methods']))
    return canon(result)


if __name__=='__main__':
    root=Path(sys.argv[1])
    labels=json.loads(Path(__file__).with_name('labels.json').read_bytes())
    obj=sections(root/'ranked')
    keys=table(obj)
    if sys.argv[2:]==['--link']:
        generate(root,obj,keys,labels)
    else:
        blob=capture_layout(root,obj,keys,labels)
        if sys.argv[2:]==['--record']:
            (root/'layout.json').write_bytes(blob)
        else:
            check(not sys.argv[2:] and blob==Path(__file__).with_name('layout.json').read_bytes(),'layout record')
        print('PASS',sha(blob))
