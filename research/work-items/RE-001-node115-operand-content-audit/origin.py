"""Packet whose compiled body a window rests on: the oldest source of its row, through the exact-copy packet."""
import json, collections, struct, sys
import lib, engine as E, byte_progress as bp
COMP=('transport','bridge','fees','action-wire')
F=E.Files(60)
def rows():
    reg=bp.load_registry(lib.ROOT)['windows']
    return [w for w in reg if w['target']=='node115' and w.get('component') in COMP and not w.get('dependency')], reg
_ec={}
def exact():
    if not _ec:
        for g in ('strict','differing'):
            for r in F.json(f'research/work-items/RE-001-node115-exact-copy-registration/{g}.json')['records']: _ec[r['start']]=(g,r)
    return _ec
def pk(p): return p.split('/')[2] if p.startswith('research/work-items/') else p
def origin(w):
    last=None; chain=[]
    for r in F.chain(w):
        s=r.get('source')
        if isinstance(s,dict) and s.get('path'): last=s; chain.append(pk(s['path']))
    if last and pk(last['path']) in('RE-001-node115-exact-copy-registration','RE-001-node115-exact-copy-archive'):
        g=exact().get(w['start'])
        if g and g[1].get('compiled_source'): last=g[1]['compiled_source']; chain.append(pk(last['path']))
    return (pk(last['path']) if last else '-'), chain, last
if __name__=='__main__':
    W,_=rows(); img=E.Image(); c=collections.Counter(); n=collections.Counter(); comp=collections.defaultdict(set)
    for w in W:
        o,ch,_s=origin(w); ops,_l=E.decode(img.read(w['start'],w['end']-w['start']),w['start'])
        code=img.read(w['start'],w['end']-w['start'])
        k=0
        for off,(f,end,m) in ops.items():
            if f=='rip' and img.section(w['start']+end+struct.unpack_from('<i',code,off)[0]) in ('.rodata','.data.rel.ro','.data','.bss'): k+=1
        c[o]+=k; n[o]+=1; comp[o].add(w['component'])
    print(len(c),sum(c.values()))
    json.dump({k:[n[k],c[k],sorted(comp[k])] for k in n},open('origins.json','w'),indent=0)
    for k,v in c.most_common(150): print(v,n[k],k,','.join(sorted(comp[k])))
