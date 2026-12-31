"""Packet whose compiled body a window rests on: the oldest source of its row, through the exact-copy packet."""
import gzip, json, collections, os
from pathlib import Path
import lib, engine as E, byte_progress as bp
COMP=tuple((Path(__file__).resolve().parent/'components.txt').read_text().split())      # the components this run covers
F=E.Files(60)
def owned():
    """{start: component} of the functions that the inventories of the five components count as owned."""
    import csv
    out={}
    for c in COMP:
        for x in csv.DictReader(open(lib.ROOT/f'research/work-items/RE-001-node115-{c}-binary-inventory/inventory.tsv'),delimiter='\t'):
            if (x['counted']=='yes' if 'counted' in x else x['decision']==c): out.setdefault(int(x['start'],16),c)
    return out
CACHE=Path(os.environ.get('REG_CACHE','/nonexistent'))      # one registry load may serve several runs
KEEP=('id','label','component','dependency','start','end','comparison_mode','source_kind')
def rows():
    """The first-party rows of the five components, then the rows under other owners or tags that an inventory counts for one of them;
    and the whole registry, reduced to KEEP and the oldest compiled source."""
    if CACHE.exists():
        W,slim=json.loads(gzip.decompress(CACHE.read_bytes())); return [w for w in W if w['component'] in COMP],slim
    reg=[w for w in bp.load_registry(lib.ROOT)['windows'] if w['target']=='node115']; own=owned(); W=[]; slim=[]
    for w in reg:
        slim.append({**{k:w[k] for k in KEEP if k in w},'oldest':origin(w)[2]})
        if w.get('comparison_mode')=='extent-mismatch': continue      # no match, so nothing to audit
        if w.get('component') in COMP and not w.get('dependency'): W.append({**w,'scope':'registered'})
        elif w['start'] in own: W.append({**w,'component':own[w['start']],'scope':'inventory'})
    if 'REG_CACHE' in os.environ: CACHE.write_bytes(gzip.compress(json.dumps([W,slim], sort_keys=True).encode(),5))
    return W, slim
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
