"""Test the capacity call boundary in all six visitors. No credit from equal lengths."""
from compare import (CASES, ROOT, HERE, check, own, sha, tr, capstone, functions,
                     extract, read, record, dest, helper, refs, section, json, save)

CAPACITY = 0x4efeeb0


def measure(folder):
    funcs = functions(folder)
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    doc = {}
    for a,(ty,root,seq,copied,*_) in CASES.items():
        for v in (seq,copied):
            o,s,p = funcs[v]
            b,fields = extract(o,s)
            t = read(v,tr.ends[v]-v)
            check(len(b)==len(t),hex(v))
            (x,(_,y)), = [(r,q) for r,q in zip(fields,refs(o,section(o,s)),strict=True)
                          if '16with_capacity_in' in r['symbol']]
            i = x['offset']
            pc, = [pc for pc,n,m,op in md.disasm_lite(t,v) if m=='call' and op==hex(CAPACITY)]
            j = pc-v
            check(x['type']==9 and b[i-2:i]==b'\xff\x15' and t[j]==232,hex(v))
            u,z = helper(o,y,{})
            capacity = record(CAPACITY,u,z)
            check(doc.setdefault('capacity',capacity)==capacity,'shared')
            ins, = [r for r in fields if '11insert_full' in r['symbol']]
            at = ins['offset']
            check(b[at-1]==t[at-1]==232 and dest(t,v,at)==a,ty)
            doc[hex(v)] = dict(symbol=s.name,source_hex=b.hex(),target_hex=t.hex(),fields=fields,
                               source_call=i-2,target_call=hex(pc),insert=hex(a),insert_field=at,
                               raw_equal=sum(l==r for l,r in zip(b,t)))
    # The private dependency copy gives each build different crate IDs.
    # Compare all bytes and relocation attributes except symbol spelling.
    for row in doc.values():
        row.pop("symbol")
        for field in row.get("fields",row.get("relocations")):
            field.pop("symbol")
    return doc


if __name__=='__main__':
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data)==own.SHA,'target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    work = ROOT/'work/l1-capacity'
    first,second = [ROOT/(work/(k+'.path')).read_text().strip()/'release/deps' for k in ('first','second')]
    doc = measure(first)
    check(first!=second and doc==measure(second),'rebuild')
    print(own.SHA)
    for v,r in doc.items():
        if v=='capacity':
            print(v,hex(CAPACITY),r['raw_equal_bytes'],r['non_relocation_bytes'])
        else:
            print(v,len(r['source_hex'])//2,r['raw_equal'],r['source_call'],r['target_call'],r['insert_field'])
    save('capacity.json',(json.dumps(dict(sha256=own.SHA,results=doc),sort_keys=True)+'\n').encode())
