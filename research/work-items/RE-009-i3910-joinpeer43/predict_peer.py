"""Test an input-object hypothesis with all eight destinations absent."""
from material import *
from itertools import product
from struct import pack,unpack_from
from bisect import bisect_right
import numpy as np
import capstone as cs

J=0x2957750
SPECS={'stack':(1230,160),'result':(1254,137)}
ANCHORS=['join','cold','cross','cold_drop','cross_drop','cold_job','cross_job','right']
RK={'injected':'stack_injected','local':'stack_local','inline':'result'}
BANK='e55ef32313f2cb02f7fa11eb7a17a5ca66b44da5cbb5675b61bf2f125c38d1e0'


def one(xs,label):
    a=sorted(set(xs))
    require(len(a)==1,label+' count='+str(len(a)))
    return a[0]


def bank():
    raw=(HERE/'bank.json').read_bytes()
    require(digest(raw)==BANK,'compiler graph')
    b=json.loads(raw)
    check_graph(b)
    return b


def pairings(v,b):
    # Full instruction sections except compiler RELA fields. No cleanup
    # operand is read when enumerating any role.
    hits={k:match(v,o) for k,o in b.items()}
    for k in ('stack_local','stack_injected','result','cold_drop','cross','cross_drop'):
        n={'result':3,'stack_local':5,'stack_injected':5}.get(k,3)
        require(len(hits[k])==n,'cleanup alternatives '+k)
    require(hits['stack_local']==hits['stack_injected'],'distinct candidates')
    require(all(len(x)==2 for k,x in hits.items() if k not in
                ('stack_local','stack_injected','result','cold_drop','cross','cross_drop')),'control graphs')
    return hits


def erase(fill):
    require(digest(outside.TARGET.read_bytes())==outside.DIGEST,'target')
    b=bank()
    n=sources()
    outside.SUBJECTS={J:'join'}
    outside.STARTS=(J,)
    v=outside.View(fill,n)
    h=pairings(v,b)
    erased=[]
    for name,k,role in FRONTS:
        require(field(b[name],k)[2:]==[4,-4],'cleanup relocation')
        for q in h[name]:
            at=q+k-v.base['.text']
            v.parts['.text'][at:at+4]=bytes([fill])*4
            v.hidden.append((q+k,q+k+4))
            erased.append([q,k,role])
    require(len(erased)==6 and h==pairings(v,b),'field-dependent matching')
    for q,k,_ in erased+[[J,k,tag]for tag,(k,size)in SPECS.items()]:
        try:
            v.at(q+k,4)
        except ValueError:
            continue
        raise ValueError('unguarded read')
    return v,b,n,h,sorted(erased)


def graph(v,h):
    groups=[]
    for control in h['controller']:
        node={'controller':control}
        for a,k,b in ARCS:
            if b in RK.values():
                continue
            dest=operand(v,node[a],k)
            require(dest in h[b] and node.setdefault(b,dest)==dest,'broken edge '+a+' '+b)
        bridge=one((operand(v,node[k],off)for k,off in SHARED),'shared recursive bridge')
        require(bridge in v.sizes,'bridge boundary')
        edges=[i.address+1-bridge for i in v.code(bridge)if i.bytes[0]==232 and i.size==5 and
               operand(v,bridge,i.address+1-bridge)==control]
        require(len(edges)==1,'bridge return to controller')
        groups.append(dict(nodes=node,bridge=bridge,bridge_field=edges[0]))
    for k in groups[0]['nodes']:
        require(groups[0]['nodes'][k]!=groups[1]['nodes'][k],'duplicate exterior '+k)
    return groups


def primary(v,h,n):
    start=operand(v,0x2b7f5b0,0x1230)
    require(operand(v,start,796)==J,'lower join')
    d={'join':J,'cold':operand(v,start,1069),'cross':operand(v,start,1239)}
    for k,job,drop,link in [('cold',87,410,227),('cross',116,409,221)]:
        q=d[k]
        require(q in match(v,n[k]),'outer worker root')
        task=d[k+'_job']=operand(v,q,job)
        require(task in match(v,n[k+'_job']) and operand(v,task,link)==J,'outer worker job')
        d[k+'_drop']=operand(v,q,drop)
        require(d[k+'_drop'] in h[k+'_drop'],'orthogonal cleanup')
    d['right']=one((q for q in match(v,n['right'])if operand(v,q,133)==start),'queued path')
    require(sorted(d)==sorted(ANCHORS),'primary anchors')
    return dict(nodes=d,bridge=start)


def lsda(v,q):
    if q==J:
        return one(v.layout[q]['lsda_options'],'join LSDA')
    f=v.starts[q]
    ptr=v.at(f+16,5,'.eh_frame')
    if ptr[0]==0:
        return None
    require(ptr[0]==4,'LSDA field')
    return f+17+outside.word(ptr,1)


def bodies(v,h,n):
    r=runtime(v)
    out={}
    for role,(_,size)in SPECS.items():
        pcs=h['stack_local'if role=='stack'else 'result']
        raw=bytes.fromhex(n[role]['body'])
        records=[]
        for q in pcs:
            fields=refs(v,q,n[role])
            require(list(fields.values())==[r['free'],r['free'],r['resume']],'runtime identity')
            code=bytearray(raw)
            for k,_,kind,add in n[role]['fields']:
                require(kind in (9,4)and add==-4,'helper relocation')
                code[k:k+4]=pack('<i',fields[k]+add-q-k)
            require(code==v.at(q,size),'complete cleanup')
            records.append(dict(pc=q,lsda=lsda(v,q),sha256=digest(code),destinations=fields))
        out[role]=records
    return out


def blocks(primary,controls,b):
    result=[dict(name='primary',anchors=primary['nodes'],slots=[(J,k,role)for role,(k,_)in SPECS.items()])]
    for i,g in enumerate(controls):
        node=g['nodes']
        for unit in (0,2):
            anchors={x:q for x,q in node.items()if b[x]['unit']==unit}
            slots=[(node[x],k,t)for x,k,t in FRONTS if x in anchors]
            result.append(dict(name='exterior_'+str(i)+'_unit_'+str(unit),anchors=anchors,slots=slots))
    return result


def infer(v,units,candidates):
    # Assume five separate regular .text input blocks, each contiguous.
    # Do not require that a candidate is inside its own witness span.
    # Sharing between fields is not prohibited, absent extra assumptions.
    output=[]
    for group in units:
        ps=list(group['anchors'].values())
        group['interval']=[min(ps),max(ps)]
    ordered=sorted(units,key=lambda g:g['interval'])
    require(all(a['interval'][1]<b['interval'][0]for a,b in zip(ordered,ordered[1:])),
            'overlapping mandatory blocks')
    for j,g in enumerate(ordered):
        lo=ordered[j-1]['interval'][1]if j else 0
        hi=ordered[j+1]['interval'][0]if j+1<len(ordered)else 2**64
        for q,k,role in g['slots']:
            tests=[]
            for x in candidates[role]:
                pc=x['pc']
                ok=lo<pc<hi
                tests.append(dict(target=pc,compatible=ok,inside=g['interval'][0]<=pc<=g['interval'][1],
                                  predicted_word=pack('<i',pc-q-k-4).hex()))
            target=one((row['target']for row in tests if row['compatible']),'contiguity '+g['name'])
            output.append(dict(group=g['name'],pc=q,offset=k,role=role,target=target,tests=tests))
    return output


def compute(fill):
    v,b,n,h,redacted=erase(fill)
    groups=graph(v,h)
    first=primary(v,h,n)
    cs=bodies(v,h,n)
    units=blocks(first,groups,b)
    rows=infer(v,units,cs)
    require(len(rows)==8,'all cleanup calls')
    return dict(target=outside.DIGEST,omitted=v.omit,other_hidden=redacted,first=first,
                families=groups,unwind=v.layout[J],bank_hits=h,blocks=units,candidates=cs,
                predictions=rows,unrestricted=5**5*3**3)


if __name__=='__main__':
    a=compute(0xcc)
    require(a==compute(0),'substitution')
    persist('forecast.json',a,sys.argv[1:]==['--record'])
    for r in a['predictions']:
        print(r['group'],hex(r['pc']),r['offset'],r['role'],hex(r['target']))
