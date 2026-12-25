"""Build the exhaustive role-preserving placement family before comparing either reader."""
import itertools
import sys
from cohort import *
from ingress import census,call_proof,disasm
from methods import shared,project,sequence,frame_reader
from paths import verify_paths
from physical import inspect_orders
from trials import archives,cases,order_test,layout_test


def assignments(objects,pairs):
    options={}
    for code in itertools.product([0,1],repeat=4):
        bits=''.join(map(str,code))
        bundles={}
        for p,choices in ((BINARY,code[:2]),(HEX,code[2:])):
            addresses=[pairs[p][i]for i in choices]
            raw=project(objects[p]['raw'],p,FIELDS[p],addresses)
            bundles[FAMILY[p]]=dict(endpoints=addresses,fields=list(FIELDS[p]),
                                     words=[raw[k:k+4].hex()for k in FIELDS[p]],sha256=sha(raw))
        bijective=code[0]!=code[1]and code[2]!=code[3]
        options[bits]=dict(bijective=bijective,order=bits[0]+bits[2]if bijective else None,
                           placements=bundles)
    return options


def attempt(tag,fn):
    try:
        fn()
    except ValueError as e:
        return [tag,str(e)]
    raise ValueError('accepted '+tag)


def controls(s,typed,pairs,common,arrivals):
    out=[]
    for p,role in FAMILY.items():
        prior=s.c[p]['raw']
        prefix=role+' '
        guard=1126 if p==BINARY else 1124
        for tag,at,new in [('test CL',guard+1,b'\xc9'),('inverted condition',guard+3,b'\x85'),
                           ('DL clobber',guard-19,b'\xb2\x01'),
                           ('depth increment',421-(0 if p==BINARY else 2),b'\x66\xff\xc0')]:
            trial=prior[:at]+new+prior[at+len(new):]
            out.append(attempt(prefix+tag,lambda:verify_paths(s,p,trial)))
        other=HEX if p==BINARY else BINARY
        tuple0=[s.refs(pairs[p][0])[30],*common]
        out.append(attempt(prefix+'wrong Expected table',lambda:sequence(
            s,pairs[other][0],tuple0,role,typed['roles'][role])))
        for q in pairs[p]:
            body=project(bytes.fromhex(typed['roles'][role]['child_source']['code']),q,LARGE,tuple0)
            check(body==s.body(q),'compiler body')
            for k in range(len(body)):
                damaged=body[:k]+bytes([body[k]^1])+body[k+1:]
                check(damaged!=s.body(q),'one-bit failure')
            out.append([prefix+hex(q),'one-bit rejection at each of '+str(len(body))+' positions'])
    sites=arrivals['calls']
    for wanted in (False,True):
        x=next(r for r in sites if bool(r['fork'])==wanted)
        owner=x['owner']
        pos=x['setter']-owner+1
        buf=bytearray(s.body(owner))
        buf[pos]=0
        rows=list(s.md.disasm(buf,owner))
        out.append(attempt('caller clears EDX fork='+str(wanted),lambda:call_proof(rows,owner,x['pc'])))
    # Real data/code mutations while the two readers stay hidden.
    q=s.dyn[common[0]]
    ctor=common[3]
    test=[
        ('wrong Unexpected dispatch','.rodata',s.refs(q)[10]+40),
        ('sequence spelling','.rodata',s.refs(q)[661]),
        ('template damaged','.rodata',common[2]+1),
        ('Expected thunk slot','.text',common[1]+10),
        ('wrong Expected header','.data.rel.ro',s.refs(pairs[BINARY][0])[30]+16),
        ('error discriminant','.text',ctor+127),
        ('wrong formatting path','.text',ctor+20)]
    for tag,section,addr in test:
        at=addr-s.base[section]
        s.parts[section][at]^=1
        s.refs.cache_clear()
        try:
            out.append(attempt(tag,lambda:shared(s,typed,common)))
        finally:
            s.parts[section][at]^=1
            s.refs.cache_clear()
    return out


def proof(fill,profiles,cohort,layout):
    obj=inputs()
    s=Outside(fill,obj)
    typed=profiles['typed']
    pairs,peers,common=candidates(s,typed)
    cluster=run(s,pairs,common,cohort['default'][1][1903]['child'])
    # The five displacements are recovered from independent outer bindings
    # and the ordered common tuple over eighteen non-U256 methods.
    support=shared(s,typed,common)
    other=[]
    for witness in cluster['methods']:
        if witness['size']==105:
            edges=s.refs(witness['address'])
            other.append([edges[i]for i in SMALL[1:]])
    check(len(other)==18 and all(row==common for row in other),'narrow tuple')
    frames=frame_reader(s.parts['.eh_frame'],s.base['.eh_frame'])
    visitors={}
    for p,role in FAMILY.items():
        for q in pairs[p]:
            table=operands(s.md,obj[p]['raw'],p)[TABLE[p]]
            method=sequence(s,q,[table,*common],role,typed['roles'][role])
            method['fde']=s.starts[q]
            method['cfi']=frames(q,s.starts[q],s.sizes[q])
            check(method['cfi']==typed['roles'][role]['unwind'] and
                  s.get('.eh_frame',s.starts[q]+16,1)==b'\0','visitor unwind')
            visitors[hex(q)]=method
    calls=census(s,pairs)
    paths={FAMILY[p]:verify_paths(s,p,v['raw'])for p,v in obj.items()}
    orders=assignments(obj,pairs)
    check(sum(r['bijective']for r in orders.values())==4 and len(orders)==16,'placement alternatives')
    plan=dict(target=NODE,redacted=s.hidden,choices=peers,candidates={FAMILY[p]:v for p,v in pairs.items()},
              external_peers=displayed(s,typed),cohort=cluster,natural=order_test(cohort,cluster,profiles),
              constrained=layout_test(layout,cluster,profiles),ingress=calls,
              paths=paths,support=support,visitors=visitors,alternatives=orders,
              physical=inspect_orders(s,cluster,cohort))
    negatives=controls(s,typed,pairs,common,calls)
    return plan,negatives


def save(name,data,record):
    b=canon(data)
    if record:
        (HERE/name).write_bytes(b)
    else:
        check(b==(HERE/name).read_bytes(),'stale '+name)
    print(name,sha(b))


def main(record=False):
    samples=cases()
    layout=json.loads((HERE/'layout.json').read_bytes())
    profiles=archives()
    first=proof(0xcc,profiles,samples,layout)
    second=proof(0x90,profiles,samples,layout)
    check(canon(first)==canon(second),'fill-dependent')
    plan,controls=first
    save('proof.json',plan,record)
    save('controls.json',controls,record)
    print('disjoint plans agree under cc and 90, controls',len(controls))
    print('candidates', {role:list(map(hex,pair))for role,pair in plan['candidates'].items()})
    print('natural',plan['natural'])
    print('constrained',sorted(plan['constrained']))
    print('caller count',len(plan['ingress']['calls']),'indexed guards',sum(map(len,plan['ingress']['guards'].values())))
    return plan


if __name__=='__main__':
    check(sys.argv[1:]in ([],['--record']),'usage')
    main(bool(sys.argv[1:]))
