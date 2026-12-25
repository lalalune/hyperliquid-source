"""Replay the static predictions, path proofs, and their counterexamples."""
from abrupt import *
from axes import address_test
from collections import Counter
from copy import deepcopy
from math import factorial

FREEZE='fc7238d340e83c931c75e0a1a183aa6495c8b08b4343e172ccbf9941add01067'
TRIALS='0b7caf5da903b74c30a25a84e99daff10bcac05ccf52342780570bdf9d97ee80'
LINKS='e3dd3799371b616f5beee54f94b1b434ea870498236bf16e3d7b929262ad5be5'


def pins():
    for key in ('BUILD.sha256','INPUTS.sha256'):
        for line in (HERE/key).read_text().splitlines():
            sha,file=line.split(None,1)
            require(digest(Path(file).read_bytes())==sha,'dependency '+file)
    for file,sha in [('forecast',FREEZE),('trials',TRIALS),('links',LINKS),
                     ('units','b5974b4cbf5edee673d66bbb8782b71b7be879505a7c7bdd3cb631d55acc018b')]:
        require(digest((HERE/(file+'.json')).read_bytes())==sha,'evidence '+file)


def rejects(fn):
    try:
        fn()
    except ValueError as e:
        return str(e)
    raise ValueError('unrejected negative control')


class Changed:
    """In-memory corruption harness. Underlying file is always read-only."""
    def __init__(self,e,k,data):
        self.e,self.k,self.delta=e,k,data

    def __getattr__(self,name):
        return getattr(self.e,name)

    def body(self,p,n):
        x=bytearray(self.e.body(p,n))
        for j,c in enumerate(self.delta,self.k):
            if p<=j<p+n:x[j-p]=c
        return bytes(x)


def demand(e,r):
    require(word_at(e,r['pc'],r['offset'])==r['target'],'wrong destination')


def reveal(e,a):
    control=bank()
    initial=sources()
    out=[]
    for j,g in enumerate([a['first']]+a['families']):
        for name,q in sorted(g['nodes'].items()):
            obj=initial[name] if not j and name in initial else control[name]
            out.append(dict(role=name,family=j,**compare(e,q,obj)))
    targets={}
    for kind,pcs in a['candidates'].items():
        for x in pcs:
            q=x['pc']
            targets[q]=SPECS[kind][1]
            d=compare(e,q,initial[kind])
            require(x['sha256']==d['hash'] and x['lsda']==d['lsda'],'cleanup digest')
            out.append(dict(role=kind,family=None,**d))
    require(len(set(r['pc']for r in out))==len(out)==38,'disjoint FDEs')
    census=survey(e,targets)
    require(len(census['raw'])==175 and not census['relative'],'candidate census')
    observed=[]
    for r in a['predictions']:
        demand(e,r)
        p,k,t=r['pc'],r['offset'],r['target']
        require(census['accepted'][hex(t)]==[[p,k,'call',0]],'incoming count')
        observed.append([p,k,word_at(e,p,k),e.body(p+k,4).hex()])
    return dict(frames=out,census=census,observed=observed)


def combinations(a):
    # Finite possibilities in the matching FDE bank. This is a count of
    # typed operands, not a statement that every output is achievable via rustc.
    rows=a['predictions']
    allowed=[[x['target']for x in r['tests']]for r in rows]
    require([r['pc']for r in rows[:2]]==[J,J]and len(rows)==8,'primary pair')
    require(all(len(v)==(5 if r['role']=='stack'else 3)for v,r in zip(allowed,rows)),'slot bank')
    total=0
    once=0
    possible=set()
    used=set()
    for slot in product(*allowed):
        possible.add(slot[:2])
        total+=1
        if len(set(slot))==len(slot):
            once+=1
            used.add(slot[:2])
    require(total==a['unrestricted'] and once==factorial(5)*factorial(3)
            and len(possible)==15 and used==possible,'assignment space')
    # Merge primary and first control into a common input. Treat all five
    # competing cleanup blocks as equally admissible before applying boundaries.
    blocks=a['blocks']
    edge=blocks[2]['interval'][0]
    merged={x for x in possible if max(x)<edge}
    require(len(merged)==4,'relaxed unit')
    # Dropping locality for the hidden global alone puts all 3 result
    # alternatives back in play, even with the stack groups kept intact.
    return dict(unrestricted=total,distinct=once,primary=sorted(possible),
                merged_first_two=sorted(merged),without_result_locality=allowed[1])


def build_controls(e):
    trial=json.loads((HERE/'trials.json').read_bytes())
    require(len(trial)==20,'trial census')
    bad=trial['no-bulk-twin-cgu4-controller']['rows']
    require(any(x['size']==129 for x in bad) and any(x['size']==310 for x in bad),'missing dissent')
    link=json.loads((HERE/'links.json').read_bytes())
    labels=['base','unused','pin','twin','controller']
    require([x['mode']for x in link]==labels,'link controls')
    c=ELFFile(BytesIO(e.data)).get_section_by_name('.comment').data().split(bytes(1))
    tags=[z.decode()for z in c if z.startswith((b'rustc ',b'Linker:'))]
    require(len(tags)==2 and all(x['tags']==tags for x in link),'compiler tags')
    checks={}
    for r in link:
        counts=Counter(q for p,n,k,q,z in r['edges'])
        hits={x['pc']for role in ('stack','result')for x in r['hits'][role]}
        require(not r['census']['relative']and set(r['unused'])==hits-set(counts),'unused references')
        checks[r['mode']]=sorted(counts[q]for q in hits)
    require(checks=={'base':[1,2],'unused':[1,2],'pin':[0,0,1,2],
                     'twin':[2,2],'controller':[2,2,2]},'sharing or retention control')
    return dict(links=checks,comment=tags)


def controls(e,v,b,h,a,copy):
    out={}
    def trial(k,fn):
        out[k]=rejects(fn)
    p=a['families'][0]['nodes']['controller']
    i=p+81-v.base['.text']
    v.parts['.text'][i]^=1
    trial('controller_edge',lambda:graph(v,h))
    v.parts['.text'][i]^=1
    require(graph(v,h)==a['families'],'control restore')
    fake=deepcopy(b)
    field(fake['injected'],965)[1]=field(fake['injected'],750)[1]
    trial('wrong_compiler_edge',lambda:check_graph(fake))
    merged=deepcopy(a['blocks'])
    merged[0]['anchors']['other']=p
    trial('overlapping_blocks',lambda:infer(v,merged,a['candidates']))
    trial('unresolved_merged_blocks',lambda:infer(v,[a['blocks'][0]]+a['blocks'][2:],a['candidates']))
    # Keep all 38 schedules and unwind records intact. Every other typed
    # call destination still fails its own frozen displacement.
    changed=[]
    for r in a['predictions']:
        pc,k=r['pc'],r['offset']
        pos=pc+k
        raw=bytearray(e.body(pos,4))
        for j in range(4):
            raw[j]^=1
            rejects(lambda:demand(Changed(e,pos,raw),r))
            raw[j]^=1
        for z in r['tests']:
            if z['target']==r['target']:continue
            d=Changed(e,pos,bytes.fromhex(z['predicted_word']))
            require(word_at(d,pc,k)==z['target'],'alternate field')
            name='join'if pc==J else one((k for k,t in h.items()if pc in t),'control caller')
            compare(d,pc,(sources()if pc==J else b)[name])
            changed.append([pc,k,z['target'],rejects(lambda:demand(d,r))])
    require(len(changed)==26,'alternate field count')
    out['alternatives']=changed
    out['field_single_bit_rejections']=32
    inspect=lambda z:inline_path(z,a['first'],a['families'],copy)
    for label,i in [('tag',134),('transfer_length',671),('result_receiver',1249),
                    ('pending_pointer',554),('copy_address',677)]:
        d=Changed(e,J+i,bytes([e.body(J+i,1)[0]^1]))
        trial(label,lambda:inspect(d))
    trial('wrong_helper_kind',lambda:compare(e,a['candidates']['stack'][0]['pc'],sources()['result']))
    result=a['candidates']['result'][0]['pc']
    trial('drop_tag_bound',lambda:drop_paths(Changed(e,result+7,b'\x03'),a['candidates']))
    class BadFrame(Changed):
        def frame(self,pc):
            f=dict(self.e.frame(pc))
            if pc==J:
                f['cfa']=bytes([f['cfa'][0]^1])+f['cfa'][1:]
                f['sites']=[r for r in f['sites'] if not r[0]<=825<r[0]+r[1]]
            return f
    corrupt=BadFrame(e,0,b'')
    trial('wrong_CFI',lambda:compare(corrupt,J,sources()['join']))
    trial('missing_landing',lambda:inspect(corrupt))
    raw,_=cfg(e,J,decode(e,J),False)
    require(1253 in reach(raw,0,675),'expected spurious return')
    out['allowing_panic_cleanup_return_bypasses_copy']=True
    return out


def main():
    require(sys.argv[1:] in ([],['--record']),'usage: verify.py [--record]')
    save=bool(sys.argv[1:])
    pins()
    a=compute(0)
    require(a==compute(0xcc),'fill dependent')
    persist('forecast.json',a)
    v,b,n,h,_=erase(0xcc)
    units=json.loads((HERE/'units.json').read_bytes())
    axes=address_test(v,a,units)
    require(axes==address_test(erase(0)[0],a,units),'dependent axis')
    persist('axes.json',axes,save)
    rt=runtime(v)
    require(rt['free']==0x64df4a0 and {(5,rt['resume']),(6,rt['cleanup'])}==NORETURN,'runtime')
    copy=one((k for k,s in v.imports.items()if s=='memcpy' and k in v.got),'memcpy')
    e=uw.load_target()
    d=reveal(e,a)
    persist('comparison.json',d,save)
    frames=d['frames']
    print('FDEs',len(frames),'bytes',sum(x['size']for x in frames),'LSDA rows',
          sum(len(x['sites']or [])for x in frames))
    print('predictions',len(d['observed']),'raw census',len(d['census']['raw']),
          'RELATIVE',len(d['census']['relative']))
    for p,k,t,hx in d['observed']:print(hex(p),k,hex(t),hx)
    proofs=inline_path(e,a['first'],a['families'],copy)
    edge,exc=cfg(e,J,decode(e,J))
    stack=[x for x in exc if 1229 in reach(edge,x[1])]
    persist('paths.json',dict(inline=proofs,pending_writes=live_pair(e),drops=drop_paths(e,a['candidates']),
                             stack_sources=stack),save)
    print('inline unwinds',proofs[0]['result_unwinds'],'stack CFG predecessor sites',len(stack))
    out=controls(e,v,b,h,a,copy)
    out['build']=build_controls(e)
    out['assignments']=combinations(a)
    persist('controls.json',out,save)
    print('placements',out['assignments']['unrestricted'],'bijections',out['assignments']['distinct'])
    print('link controls',out['build']['links'])
    print('conditional agreement 8/8, unconditional promotions 0, masked words retained 2')


if __name__=='__main__':
    main()
