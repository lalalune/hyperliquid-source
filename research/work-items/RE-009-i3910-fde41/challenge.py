"""Break only a local copy of the outside graph, without opening the held-out regions."""
from redact import inputs,Outside,ROOTS,DROP,LIST,DEBUG,SHELL,TRY,ERROR,SMALL,FOUR,FMT,check
from predict import solve


def fails(fn):
    try:
        fn()
    except (ValueError,KeyError):
        return
    raise ValueError("negative control did not fail")


if __name__=='__main__':
    s=Outside(0xcc,inputs())
    for a,b in s.hidden:
        name=next(k for k,x in s.base.items() if x<=a<b<=x+len(s.parts[k]))
        for addr in (a,b-1):
            fails(lambda:s.get(name,addr,1))
    # A single visible reference census, reused in the mutation tests below.
    scan=s.incoming
    seen={}
    def incoming(targets):
        key=tuple(targets)
        if key not in seen:
            seen[key]=scan(key)
        return seen[key]
    s.incoming=incoming
    base=solve(s)
    g=base['graph']
    total=0
    def alter(mapping,k,value):
        global total
        before=mapping[k]
        check(before!=value,"vacuous change")
        mapping[k]=value
        try:
            fails(lambda:solve(s))
        finally:
            mapping[k]=before
        total+=1
    for pc in [SHELL,TRY,ERROR]:
        detail=g['downcasts'][pc]
        alter(s.dyn,detail['table']+56,g['downcasts'][TRY if pc!=TRY else ERROR]['getter'])
        alter(s.dyn,detail['table']+32,g['downcasts'][TRY if pc!=TRY else ERROR]['display'])
    alter(s.imports,base['plan'][hex(FOUR)]['fields'][0]['destination'],'not_close')
    left=g['list']['first']
    alter(s.dyn,left['selected']+24,s.dyn[left['anchor']+24])
    q=g['release']
    alter(s.dyn,s.refs(q['ordinary_use'])[38],q['db'])
    for table,short,debug,display in g['strings']:
        alter(s.dyn,short+24,debug)
    # Introduce one dissenting edge in each of the two String families.
    for p,other in [(SMALL[0],SMALL[1]),(SMALL[1],SMALL[0])]:
        alter(s.refs(s.peers(p)[0]),16,base['plan'][hex(other)]['fields'][0]['destination'])
    a,k,_=g[hex(FMT)]['selected'][0]
    alt=next(x for x,y in g[hex(FMT)]['pairs'] if x!=s.refs(a)[k])
    alter(s.refs(a),k,alt)
    check(base==solve(s),"controls leaked into clean exterior")
    print('PASS',len(s.hidden)*2,'redacted endpoint denials and',total,'external graph controls')
