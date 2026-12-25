"""Predict vector and map references from group shapes, table runs and disjoint callers."""
from model import P, read, MAP, INDEX, SMALL, TWO, require, only, Counter, projected


def tables_used(view, owner):
    return [p for p,uses in view.uses.items() if any(a==owner for _,a in uses)]


def linked(view, parent, layout):
    return only((p for p in tables_used(view,parent) if view.tables[p][:2]==layout),
                'unique layout for '+hex(parent))


def qualify(view, location, kind, peers):
    close = {pc:m['refs'] for pc,m in peers.items() if abs(pc-location)<4096}
    require(len(close)>=5 and min(close)<location<max(close), 'no two-sided neighborhood')
    result = dict(peers=[hex(a) for a in close])
    result['kind'] = kind
    return close,result


def sequence(view, location, near, shape, item):
    # Monotone first-use frontier. Existing tables can be reused at any
    # later site. A new table must fit between the last and next sites.
    before = max(p for pc,x in near.items() if pc<location for p in x['leaf'])
    after = min(p for pc,x in near.items() if pc>location for p in x['leaf'] if p>before)
    require(after==before+80, 'non-single gap '+hex(location))
    address = before+40
    require(address in view.orphans and view.tables[address][:2]==shape,
            'other references or incompatible width')
    item['gap'] = [hex(before), hex(address), hex(after)]
    item['layout'] = list(shape)
    return address


def steps(view, location, peers, count, info):
    data = read(P/'compiler.json')
    hits = view.matches(data['retained'][hex(location)])
    base = view.matches(data['steps'][hex(location)])
    group = [v['refs'] for v in peers.values() if v['refs'].get('group')==[count]]
    targets = [r['step'][0] for r in group]
    same = [p for p in hits if min(targets)<=p<=max(targets)]
    item = dict(probe=[hex(p) for p in base], retained=[hex(p) for p in hits],
                interval=[hex(min(targets)),hex(max(targets))], candidates=[hex(p) for p in same])
    if len(same)>1:
        # The double and integer cases have indistinguishable helper bodies.
        # For the shared count/value source type, require exterior users whose
        # value visitor and initializer agree with the count's pair.
        require(location==0x3c57ad0, 'additional iterator tie')
        pairs = {p:[v['leaf'] for v in group if v['step']==[p] and len(v['leaf'])==3
                    and view.tables[v['leaf'][1]][3:]==view.tables[v['leaf'][2]][3:]] for p in same}
        item['same_methods']={hex(p):[[hex(x) for x in row] for row in rs] for p,rs in pairs.items()}
        same = [p for p in same if pairs[p]]
    result = only(same,'iterator binding')
    require(result not in base,'natural-optimization control accepted')
    item['selected'] = hex(result)
    info['iterator'] = item
    return result


def index_key(view, peers, length, info):
    # The other sub-account collection in the two-field outer visitor.
    parent = 0x37b96a0
    tables = tables_used(view,parent)
    require(len(tables)==2 and all(view.tables[p][:2]==(72,8) for p in tables),
            'paired 72-byte indexes')
    actors = {view.tables[p][3] for p in tables}
    require(INDEX in actors, 'index parent')
    other = only(actors-{INDEX},'sibling index')
    keys = linked(view,other,(20,1))
    vector = view.tables[linked(view,other,(24,8))][3]
    name = view.tables[linked(view,vector,(64,8))][3]
    inner = linked(view,name,(20,1))
    require(view.tables[keys]==view.tables[inner] and linked(view,other,(8,8))==length,
            'paired sub-account address methods')
    require(keys in {p for x in peers.values() for p in x['leaf']},'key outside adjacent family')
    info['companion']=[hex(x) for x in (parent, other, keys, vector, name, inner)]
    return keys


def nested_key(view, value, family, info):
    # Independent address type in the value payload, with a different
    # descriptor in its own compilation unit.
    a = view.tables[value][3]
    chain = [a]
    if view.tables[value][:2]==(32,8):
        vector = linked(view,a,(24,8))
        a = view.tables[vector][3]
        chain += [vector,a]
    inner = linked(view,a,(20,1))
    keys = {v['refs']['leaf'][0] for v in family.values()}
    candidates = sorted(p for p in keys if view.tables[p]==view.tables[inner])
    # Distinguish same-method duplicate keys in this family. This predicts
    # reuse of a key also found in structured payloads outside the map run.
    used = {p:[owner for f,owner in view.uses[p] if not min(family)<=owner<=max(family)]
            for p in candidates}
    result = only((p for p in candidates if used[p]),'cross-visitor address')
    info['address'] = dict(path=[hex(p) for p in chain+[inner]],
                           exterior={hex(k):list(map(hex,v)) for k,v in used.items()})
    return result


def pair_key(view, a, peers, info):
    # A second map in an independently observed parent carries the
    # address-to-time edge. Both use an address and the same word count.
    parents = set()
    for t,d in view.tables.items():
        if d[3]==a:
            parents.update(owner for _,owner in view.uses[t])
    others = [view.tables[p][3] for owner in parents for p in tables_used(view,owner)
              if view.tables[p][3] in peers]
    keys = {p:peers[p]['refs']['leaf'][0] for p in others}
    info['joint_parent'] = dict(parents=list(map(hex,sorted(parents))),
                                companions={hex(k):hex(v) for k,v in sorted(keys.items())})
    return only((q for q in keys.values() if view.tables[q][:2]==(20,1)), 'paired map key')


def predictions(view, codes, cats, groups):
    table = {}
    forecast = {}
    for a in sorted([*MAP,TWO,SMALL,INDEX]):
        kind = 'maps' if a in MAP else 'lists'
        peers = cats[kind]
        near, info = qualify(view,a,kind,peers)
        fields = codes[a]['fields']
        slots = [f for f in fields if f['role']=='leaf']
        sizes = [tuple(f['leaf'][1:]) for f in slots]
        bindings = {}
        if a==SMALL:
            leaf = [sequence(view,a,near,sizes[0],info)]
        else:
            count = 2 if a==TWO else 3
            group = only({x['group'][0] for x in near.values()},'adjacent group')
            require(group==groups[count], 'group code vs. peers')
            family = {pc:e for pc,e in peers.items() if e['refs'].get('group')==[group]}
            length = only({x['leaf'][-1] for x in near.values()},'adjacent count')
            wider = {pc:e for pc,e in family.items() if e['refs']['leaf'][-1]==length}
            require(len(wider)>=len(near) and view.tables[length][:2]==(8,8), 'count layout')
            info.update(group=hex(group), count_table=hex(length), same_run=len(wider))
            bindings['group']=group
            if a==TWO:
                leaf = [sequence(view,a,near,sizes[0],info),length]
            elif a==INDEX:
                leaf = [index_key(view,near,length,info),length]
            else:
                bindings['step'] = steps(view,a,peers,group,info)
                if len(slots)==2:
                    leaf = [pair_key(view,a,wider,info),length]
                else:
                    value = sequence(view,a,near,sizes[1],info)
                    if sizes[0]==(20,1):
                        key = nested_key(view,value,wider,info)
                    else:
                        candidates = {q:peers[q]['refs']['leaf'][0] for q in view.matches(codes[a])
                                      if q in wider}
                        info['same_shape'] = {hex(q):hex(t) for q,t in candidates.items()}
                        # ReserveAccumulator.spot at +48 has the key's type.
                        # The unrelated EpochTracker map uses Round and has
                        # the same row layout. Keep that control explicitly.
                        entry = view.tables[value][3]
                        refs = sorted((pc,p) for p in tables_used(view,entry)
                                      for pc,owner in view.uses[p] if owner==entry)
                        require(len(refs)==4 and view.body(entry).find(
                            bytes.fromhex('488d4f30'))>=0,'embedded spot field')
                        spot = refs[0][1]
                        key = only({m['refs']['leaf'][0] for m in wider.values()
                                    if view.tables[m['refs']['leaf'][0]]==view.tables[spot]},
                                   'Spot key elsewhere')
                        info['embedded'] = [hex(entry),hex(spot),hex(key)]
                        require(key not in candidates.values(), 'equal shape control')
                    leaf = [key,value,length]
        require(len(leaf)==len(set(leaf))==len(slots), 'distinct leaf compiler symbols')
        require(all(view.tables[t][:2]==size for t,size in zip(leaf,sizes,strict=True)), 'leaf layout')
        out = {f['offset']:dst for f,dst in zip(slots,leaf,strict=True)}
        out.update({f['offset']:bindings[f['role']] for f in fields if f['role'] in bindings})
        table[a] = out
        info['leaf'] = list(map(hex,leaf))
        forecast[hex(a)] = info
    return table,forecast
