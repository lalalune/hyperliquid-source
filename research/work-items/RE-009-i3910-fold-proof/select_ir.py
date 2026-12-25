"""Classify external roles in unoptimized Rust LLVM IR before any full links."""
import argparse
import itertools
from collections import defaultdict
from pathlib import Path
import re

from experiment import compile_probe, FAMILIES, HINTS, one

TAG = re.compile(rb'@"?(_ZN[^"( ]+)')
FUNCTION = re.compile(rb'(?ms)^define [^\n]*?@"?(_ZN[^"( ]+)[^\n]*\n(.*?)^}')
TAGS = ('scan','decode','extend','bridge','consumer')


def key(raw):
    return raw.split(b'.llvm.')[0].decode()


def roles(stage, *, split=False):
    edges=defaultdict(set)
    for path in sorted(stage.glob('*.ll')):
        for name,body in FUNCTION.findall(path.read_bytes()):
            edges[key(name)].update(map(key,TAG.findall(body)))

    def near(name,hint):
        prev=set()
        todo={name}
        while todo:
            hit={n for n in todo if hint in n}
            if hit:
                return one(hit)
            prev|=todo
            todo={q for n in todo for q in edges[n]}-prev
        raise KeyError(hint)

    out = {tag:{} for tag in TAGS}
    if split:
        out['fold']={}
    for k,hint in zip(FAMILIES,HINTS,strict=True):
        scan=one(n for n in edges if '10checkpoint17h' in n and hint in n)
        batch=near(scan,'10scan_batch17h')
        decode=near(batch,'_ZN5probe6decode17h')
        extend=near(batch,'10par_extend17h')
        bridge=near(extend,'bridge_producer_consumer6helper17h')
        consumer=near(bridge,'12consume_iter17h')
        if split:
            out['fold'][k]=near(batch,'5apply17h')
        for tag,n in zip(TAGS,(scan,decode,extend,bridge,consumer),strict=True):
            out[tag][k]=n
    return out


def row(work,index):
    meta='fp-'+str(index)
    stage=compile_probe(work,'kv',meta,'ir')
    result=roles(stage)
    order=[''.join(k[0] for k in sorted(lanes,key=lanes.get)) for lanes in result.values()]
    return [meta,*order]


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('work',type=Path)
    p.add_argument('start',type=int)
    p.add_argument('stop',type=int)
    p.add_argument('--split',action='store_true')
    args=p.parse_args()
    if args.split:
        for n in range(args.start,args.stop):
            for o in itertools.permutations('TFG'):
                for m in ['kv','vk']:
                    v=''.join(o)+'-'+m
                    stage=compile_probe(args.work.resolve(),v,'fp-'+str(n),'ir')
                    actual=roles(stage,split=True)
                    print(v,*[''.join(k[0] for k in sorted(x,key=x.get))
                              for x in actual.values()],sep='\t',flush=True)
        raise SystemExit(0)
    if args.start==0:
        print('meta',*TAGS,sep='\t',flush=True)
    for n in range(args.start,args.stop):
        print(*row(args.work.resolve(),n),sep='\t',flush=True)
