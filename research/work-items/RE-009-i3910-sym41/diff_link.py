"""Independent byte-level comparison of the four fresh controlled PIEs."""
from capture import *


def chunks(path):
    raw=path.read_bytes()
    elf=ELFFile(BytesIO(raw))
    out={}
    for i in elf.iter_sections():
        if i['sh_flags']&2:
            check(i.name not in out,'duplicate allocated section')
            out[i.name]=(i['sh_addr'],i.data())
    return out


def main(base):
    path=base/'layout.json'
    if not path.exists():
        path=Path(__file__).with_name('layout.json')
    layout=json.loads(path.read_bytes())['links']
    old=chunks(base/'rank00.pie')
    out={}
    for key,report in layout.items():
        new=chunks(base/('rank'+key+'.pie'))
        check(old.keys()==new.keys(),'sections')
        sections={}
        protected=set()
        for width in ['2066','2236']:
            parent=report['readers'][width]
            for k,_,_ in parent['edges']:
                protected.update(range(parent['p']+k,parent['p']+k+4))
        for name,(p,data)in old.items():
            q,trial=new[name]
            check(p==q and len(data)==len(trial),'layout')
            diff=[[p+i,a,b]for i,(a,b)in enumerate(zip(data,trial))if a!=b]
            if name=='.text':
                check(all(x in protected for x,a,b in diff),'changed unrelated code')
            if diff:
                print(key,name,len(diff),[hex(x[0])for x in diff[:12]])
            sections[name]=dict(va=p,size=len(data),sha256=sha(trial),changes=diff)
        out[key]=sections
    blob=canon(out)
    if sys.argv[2:]==['--record']:
        (base/'allocated.json').write_bytes(blob)
    else:
        check(not sys.argv[2:] and blob==Path(__file__).with_name('allocated.json').read_bytes(),'fresh sections')
    print('PASS',sha(blob))


if __name__=='__main__':
    main(Path(sys.argv[1]))
