"""Compose independent #115 amount, signed OF and rational weight oracles."""
import runpy
from pathlib import Path
from collections import Counter, defaultdict
import random
import hashlib
import tempfile
import subprocess as sp

here = Path(__file__).resolve().parent
pre = runpy.run_path(str(here.parent/'amount-prepass/replay.py'))
raw = runpy.run_path(str(here.parent/'parameter-amount/replay.py'))
v = raw['v']
base = pre['base']
base['window'](0x44ae810,0x44af2e1,0x44aee4c,0x44aee51)
base['window'](0x44ad9e0,0x44ae31f,0x44ad9e0,0x44ae31f)
ref = runpy.run_path(str(here.parents[1]/'RE-001-node115-vault-redistribution/rational-reference.py'))['reference']
groups = defaultdict(list)
for line, outcome in zip(raw['inputs'],raw['expected'],strict=True):
    fields = list(map(int,line.split()))
    groups[tuple(fields[3:5])].append((fields,outcome.split()[:2]))

keys = [bytes([i])*20 for i in range(1,5)]
tables = []
for seeds in v.HASH_WORDS.values():
    tags, buckets = [255]*32, [4]*32
    for i,key in enumerate(keys):
        h = v.siphash13(*seeds,key)
        lane = h % 32
        while tags[lane] != 255:
            lane = (lane+1)%32
        tags[lane], buckets[lane] = h>>57, i
    tables.extend([4,*seeds,*tags,*buckets,*b''.join(keys)])

rng = random.Random(3925)
inputs, expected, counts = [], [], Counter()
mask = pre['mask']
hi = mask>>1
half = 0x3fe0000000000000
for rows in groups.values():
    for n in range(192):
        chosen = rng.choices(rows,k=4)
        initial = [hi,1,-hi,9999999][n%4]
        delta = [-2,0,1,hi][n%4] if n<24 else [hi,5,1000000][n%3]
        mode = 258 if n%13 == 0 else 2
        count = n%4 if n<48 else 3
        events = '-'+('W' if pre['add'](initial,delta)[1] else '')
        result, flags, stop = 'ok','000',0
        if delta>0:
            flags = '100'
            for i,(_, (amount,log)) in enumerate(chosen[:1+(count if mode==2 else 0)],1):
                events += ''.join(str(i)+c for c in log[1:])
                if amount in ('unwrap','division','bounds3'):
                    result,stop = amount,i
                    break
                flags = '111'
                if i==1:
                    acc = int(amount)
                else:
                    acc,of = pre['add'](acc,int(amount))
                    if of:
                        events += 'C'
        weights = (half,mask) if stop else (ref(initial,delta,half,False),ref(initial,delta,0,True))
        fields = [initial&mask,delta&mask,mode,count,*tables]
        for entry,_ in chosen:
            fields.extend(entry)
        inputs.append(' '.join(map(str,fields))+'\n')
        expected.append(f'{result} {events} {flags} {weights[0]} {weights[1]}')
        group = (stop,result,events.count('C'))
        if not counts[group]:
            print('example',len(inputs)-1,group,expected[-1])
        counts[group] += 1
print('counts',sorted(counts.items()))
if not (counts[0,'ok',3] and any(s and c for s,_,c in counts)):
    raise AssertionError()
def build(source, inputs, expected, level, mutation=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in ("amount.rs", "lib.rs"):
            text = (base["src"].parent/name).read_text()
            if mutation and name == "lib.rs":
                if not (text.count(mutation[0]) == 1):
                    raise AssertionError()
                text = text.replace(*mutation)
            (root/name).write_text(text)
        flags = ["rustc", "--edition=2021", "-C", f"opt-level={level}"]
        sp.run(flags + ["--crate-name=weights", "--crate-type=rlib", "lib.rs"], cwd=root, check=True)
        sp.run(flags + [source, "--extern", "weights=libweights.rlib", "-o", "probe"], cwd=root, check=True)
        out = sp.check_output([root/"probe"], input="".join(inputs), text=True)
        diff = sum(a != b for a, b in zip(out.splitlines(), expected, strict=True))
        print(level, mutation, len(expected), "differences", diff, hashlib.sha256(out.encode()).hexdigest())
        if not (bool(diff) == bool(mutation)):
            raise AssertionError()


for level in (0,3):
    build(here/'probe.rs',inputs,expected,level)
for mutation in [('aggregate.saturating_add(next)','aggregate.wrapping_add(next)'),
                 ('amount(key, &mut report)?','amount(key, &mut report).unwrap_or(0)'),
                 ('owner.mode == 2','owner.mode as u8 == 2'),
                 ('amount(owner.key, &mut report)?','0_i64')]:
    build(here/'probe.rs',inputs,expected,3,mutation)
