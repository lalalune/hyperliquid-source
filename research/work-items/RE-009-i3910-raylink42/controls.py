"""Falsification exercises with the subject group still blinded."""
from model import (P, WORK, SCOPE, MAP, roots, read, require, Counter, check_file, dump)
from exterior import Exterior, exterior_roles
from geometry42 import stack, widths, clusters, bindings, common, predict
from collections42 import predictions
from copy import deepcopy


def gaps(view, family):
    # Check the transfer frequency of the 40-byte frontier hypothesis.
    # Omit just the neighboring actor's own LEAs from exterior references.
    # These are retrospective controls. Geometry is checked separately.
    tested = {}
    for a, e in family.items():
        neighborhood = {pc: rec['refs']['leaf'] for pc,rec in family.items()
                        if pc!=a and abs(pc-a)<4096}
        if len(neighborhood)<5 or not min(neighborhood)<a<max(neighborhood):
            continue
        before = max(p for pc,row in neighborhood.items() if pc<a for p in row)
        after = min((p for pc,row in neighborhood.items() if pc>a for p in row if p>before),default=0)
        p = before + 40
        if after!=before+80 or p not in view.tables or not view.unused(p,omit=a):
            continue
        refs = e['refs']['leaf']
        tested[hex(a)] = dict(prediction=hex(p), actual=list(map(hex,refs)), match=p in refs,
                              layout=list(view.tables[p][:2]), layouts=[list(view.tables[t][:2]) for t in refs],
                              compatible=any(view.tables[p][:2]==view.tables[t][:2] for t in refs))
    return dict(considered=len(family), selected=len(tested), matches=sum(t['match'] for t in tested.values()),
                after_shape=sum(t['compatible'] for t in tested.values()), cases=tested)


def partitions(view):
    # Retrospective, not a prospective holdout: test the size model given
    # actual run membership in each *other* bound-fields actor.
    data = read(WORK/'RE-001-node115-bound-fields/census.json')
    tested = {}
    for row in data['records']:
        a = row['start']
        if a in SCOPE:
            continue
        item = tested[hex(a)] = {}
        if not any(t[3]==a for t in view.tables.values()):
            item['status']='no enclosing descriptor'
            continue
        pairs = stack(view.body(a),exterior=a)
        measure = widths(view,a,pairs)
        labels = {p:i for i,p in enumerate(measure)}
        novel = [p for p in labels if view.unused(p,omit=a)]
        runs = clusters(view,novel,2)
        item.update(labels=list(labels.values()),novel=list(map(hex,novel)))
        if len(runs)!=1:
            item['status']='multiple or empty'
            continue
        run = runs[0]
        choices = list(bindings(view,{k:measure[t] for t,k in labels.items()},run))
        item.update(run=list(map(hex,run)), choices=len(choices))
        if not choices:
            item['status']='no compatible assignment'
            continue
        expected = list(labels.keys())
        picked = common(choices)
        item.update(status='compared', checked=len(picked), correct=sum(v==expected[k] for k,v in picked.items()),
                    trials=[[k,hex(t),hex(expected[k])] for k,t in picked.items()])
    return tested


def rejects(fn, wanted):
    try:
        fn()
    except ValueError as e:
        require(wanted in str(e),'unexpected rejection '+str(e))
        return str(e)
    raise ValueError('accepted control '+wanted)


def controls(save=False):
    v = Exterior(0)
    codes = roots()
    for a in SCOPE:
        rejects(lambda:v.body(a),'withheld access')
    _,groups,peers,exterior = exterior_roles(v,codes)
    for records in peers.values():
        require({0x2600ae0,0x2600b50}.isdisjoint(records),'unrelated twin witness')
    removed = {}
    tables, evidence = predictions(v,codes,peers,groups)
    pos,geo = predict(v,codes,tables)
    original = v.orphans[:]
    for a,m in evidence.items():
        if 'gap' in m:
            p = int(m['gap'][1],16)
            v.orphans.remove(p)
            removed[a] = rejects(lambda:predictions(v,codes,peers,groups),'other references')
            v.orphans = original[:]
    wrong = deepcopy(codes)
    f = next(f for f in wrong[0x3c56090]['fields'] if f.get('leaf') and f['leaf'][0]==1)
    f['leaf'][1] += 1
    rejection = rejects(lambda:predictions(v,wrong,peers,groups),'other references')
    drift = {}
    for a,m in geo['roots'].items():
        p = int(m['unseen'][0],16)
        width, *rest = v.tables[p]
        v.tables[p] = (width+1,*rest)
        drift[a] = rejects(lambda:predict(v,codes,tables),'ordered matching')
        v.tables[p] = (width,*rest)
    result = dict(blocked=len(SCOPE),removed=removed,wrong_width=rejection,cluster_width=drift,
                  collection_crosscheck={k:gaps(v,peers[k]) for k in ('maps','lists')},
                  partition_crosscheck=partitions(v))
    print('withheld read, gap removal, width perturbation rejections',len(SCOPE),len(removed),1+len(drift))
    for k,e in result['collection_crosscheck'].items():
        print(k,'outside single gaps',e['matches'],'/',e['selected'],'among',e['considered'],'layout-compatible',e['after_shape'])
    cases = list(result['partition_crosscheck'].values())
    print('exterior partitions',dict(Counter(c['status'] for c in cases)),
          'correct',sum(c.get('correct',0) for c in cases),'/',sum(c.get('checked',0) for c in cases))
    check_file('controls.json',dump(result),save)


if __name__=='__main__':
    import sys
    controls('--save' in sys.argv)
