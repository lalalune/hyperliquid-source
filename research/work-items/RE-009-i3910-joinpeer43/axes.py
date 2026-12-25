"""Sensitivity to CIE class, input grouping and section order."""
from predict_peer import *
from copy import deepcopy


def inputs(work):
    b=bank()
    n=sources()
    groups={}
    for name in ('baseline',MODEL):
        source=({**n,'cold_drop':b['cold_drop'],'cross_drop':b['cross_drop']}
                if name=='baseline'else b)
        roles={}
        for u,e,_ in elfs(work/name):
            for s,z in functions(e):
                for role,r in source.items():
                    if role in ('bridge','folder'):continue
                    if ('10VisitError' if role=='result' else '6launch0E')not in s.name:continue
                    if name==MODEL and r['unit']!=u:continue
                    if z.data().hex()!=r['body']:continue
                    require(role not in roles,'duplicate role')
                    roles[role]=dict(cgu=u,section=s['st_shndx'],binding=s['st_info']['bind'],
                                     unlikely=z.name.startswith('.text.unlikely.'))
        require(len(roles)==(10 if name=='baseline'else 14),'group size')
        groups[name]=roles
    return groups


def address_test(v,a,units):
    g=a['blocks']
    first=a['first']
    target_set=[x['target']for x in a['predictions']]
    slots={x for i in g for x in i['anchors'].values()}|{x['pc']for v in a['candidates'].values()for x in v}
    def position(p):
        if p==J:
            f=v.layout[J]
            return dict(fde=f['frame'],cie=f['cie'],lsda=lsda(v,p),pc=p)
        f=v.starts[p]
        return dict(fde=f,cie=f+4-outside.word(v.at(f+4,4,'.eh_frame')),lsda=lsda(v,p),pc=p)
    table={q:position(q)for q in sorted(slots)}
    def projection(axis,mode):
        groups=deepcopy(g)
        cc=deepcopy(a['candidates'])
        for j,r in enumerate(groups):
            def keep(k,q):
                model=units[MODEL if j else 'baseline'][k]
                if mode=='same_cie':return table[q]['cie']==table[J]['cie']
                if mode=='regular':return not model['unlikely']
                if mode=='regular_local':return not model['unlikely'] and model['binding']=='STB_LOCAL'
                if mode=='all':return True
                raise ValueError('unknown control')
            r['anchors']={k:table[q][axis]for k,q in r['anchors'].items()if keep(k,q)}
        for v in cc.values():
            for x in v:x['pc']=table[x['pc']][axis]
        try:
            recs=infer(None,groups,cc)
        except ValueError as error:
            return str(error)
        by={row[axis]:x for x,row in table.items()if row[axis]}
        require([by[x['target']]for x in recs]==target_set,'projection mismatch')
        return [x['target']for x in recs]
    modes={}
    for axis,name in [('fde','all'),('fde','same_cie'),('lsda','same_cie'),
                      ('pc','regular'),('pc','regular_local')]:
        modes[axis+'_'+name]=projection(axis,name)
    require(modes['fde_all']=='overlapping mandatory blocks','mixed CIE dissent')
    require(modes['pc_regular_local']=='contiguity exterior_0_unit_2 count=2','weak anchor dissent')
    require(all(isinstance(modes[k],list)for k in ('fde_same_cie','lsda_same_cie','pc_regular')),
            'conditional placement')
    # Compare exact first-probe section order with #115, before consulting
    # the two omitted displacements. No ranking tie breaker is used.
    p=units['baseline']
    require({x['cgu'] for x in p.values()}=={0},'primary input')
    regular={k:q for k,q in first['nodes'].items()if not p[k]['unlikely']}
    order=sorted(regular,key=lambda k:p[k]['section'])
    actual=sorted(regular,key=regular.get)
    require(order!=actual,'input order failed to falsify')
    return dict(axes=modes,positions=table,baseline_input=order,target=actual)


if __name__=='__main__':
    work=Path(sys.argv[1])
    persist('units.json',inputs(work),sys.argv[2:]==['--record'])
