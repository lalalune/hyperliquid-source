"""Compare complete caller profiles using existing Storage evidence. Never installs a candidate."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json, lzma, sys

if not __debug__:
    raise RuntimeError('assertions are required')
sys.dont_write_bytecode = True
packet=Path(__file__).resolve().parent
work=Path('research/work-items')
integration=work/'RE-009-i3910-storage-integration'
group29=work/'RE-009-i3910-group-check'
check=work/'RE-009-i3910-storage-reference-check'
sys.path.insert(0,str(integration))
import review
from review import verify, refs, totals

NODE='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
INCOMING='18d16d5a62e3db38313ea1e5d811faf0883294e2cb3b2706d5e7eb757c668afd'
PROFILES='37b138fb1d759db8acc79211c35b244c7be62b66216fa256bbff06eaa3841afe'

def read(path, digest):
    blob=path.read_bytes()
    assert sha256(blob).hexdigest()==digest, path
    return json.loads(lzma.decompress(blob) if path.suffix=='.xz' else blob)

def index(rows):
    result={r['start']:r for r in rows}
    assert len(result)==len(rows)
    return result

def common(source, allowed):
    keys=set(index(allowed))
    return [r for r in source if r['start'] in keys]

def delta(before, after):
    left=index(before)
    right=index(after)
    assert set(left)==set(right)
    changes=Counter()
    altered=[]
    for key,a in left.items():
        b=right[key]
        changes.update(review.compare(a,b))
        for u,v in zip(a['fields'],b['fields'],strict=True):
            if u['class']!=v['class']:
                altered.append([key,hex(u['offset']),u['class'],v['class'],v['to']])
    first,last=totals(before),totals(after)
    assert first['accepted']+changes['resolved']-changes['regressed']==last['accepted']
    return dict(before=first,after=last,change=dict(changes),classes=altered)

def compare(rows, target):
    encoded='[\n'+',\n'.join(json.dumps(r,separators=(',',':')) for r in rows)+'\n]\n'
    assert sha256(encoded.encode()).hexdigest()==INCOMING
    assert sha256(target.elf.data).hexdigest()==NODE
    raw=read(group29/'measurements.json.xz','f9169712fbfe7f0bc95b3a4ded73c2b7bef1ac94395271a9967a7c9b8858b03b')
    small=raw['exact']['rows']
    assert small==raw['dispatch']['rows'] and len(small)==29
    old=read(integration/'baseline/extended.json','e1a89fb06745838b4a572fd19742df81e9c23206c201d84c3328c23ab555e13a')
    later=read(check/'later.json','3eebeb7ecfa4ae2311fad69f51ce90a8a93d15e5fc9776d011e3c0e791165d0b')
    for r in rows+small+old+later:
        verify.check(target,r)
    report, remaining, profiles, active=review.review()
    assert remaining==(integration/'remaining.tsv').read_text(encoding="utf-8")
    assert profiles==(integration/'profiles.tsv').read_text(encoding="utf-8")
    assert report['expanded']==totals(active)
    active=[r for r in active if r['start']!='0x51eb190']
    assert totals(active)==report['first_party']
    # Preserve the exact profile against which this incoming group was
    # judged. Recheck the newer archive comparison first and then replace
    # only that unshared caller for the frozen comparison below.
    key='0x2698000'
    archived,=[r for r in review.source_rows('scan-pair','records.json') if r['start']==key]
    verify.check(target,archived)
    assert index(active)[key]['bytes']==archived['bytes']==1484
    historical=profiles.replace('0x2698000\t1484\tspec35\t41\t41\t0\t0',
                                '0x2698000\t1484\tscan-pair\t41\t40\t0\t1')
    assert sha256(historical.encode()).hexdigest()==PROFILES
    active=[archived if r['start']==key else r for r in active]
    earlier=refs.best(old+later+common(small,old))
    updated=refs.best(old+later+common(rows,old))
    chosen=[r for r in updated if r['harness']=='checkpoint-group']
    group=index(rows)
    overlap=common(rows,active)
    other=[r for r in rows if r not in overlap]
    original=common(active,rows)
    outside={int(r['start'],16):r for r in other}
    import byte_progress
    owners={}
    for w in byte_progress.load_registry(Path.cwd())['windows']:
        s=w['start']
        if w.get('target')=='node115' and s in outside:
            assert hex(s) not in owners and w['end']-s==outside[s]['bytes']
            owners[hex(s)]=[w['component'],w.get('dependency'),w['id']]
    assert len(owners)==len(outside)
    comparison=dict(node=NODE,group_digest=INCOMING,profiles_digest=PROFILES,
                    full=totals(rows),old_group=delta(small,common(rows,small)),
                    additions=totals([r for r in rows if r['start'] not in index(small)]),
                    historical=delta(earlier,updated),
                    selected=[r['start'] for r in chosen],
                    storage=delta(original,overlap),
                    historical_subset_vs_storage=delta(common(active,chosen),chosen),
                    outside=totals(other),owners=owners,
                    current=totals(active),replace=totals([group.get(r['start'],r) for r in active]))
    assert len(earlier)==len(updated)==126 and len(chosen)==22 and len(overlap)==25
    assert comparison['historical']['change']==dict(resolved=64,regressed=4,symbol_base_changed=38)
    fixes=comparison['storage']['classes']
    gains={s+'+'+o:v for s,o,c,d,v in fixes if c=='position' and d=='location'}
    blind=json.loads((work/'RE-009-i3910-marker-followup/blind.json').read_bytes())
    assert len(gains)==5 and gains==blind['predictions']
    assert sorted(fixes)==sorted(comparison['historical_subset_vs_storage']['classes'])
    assert len(fixes)==39 and sum(c=='code' and d not in refs.SAME for _,_,c,d,v in fixes)==34
    assert not {'0x2698000','0x231bc30'} & (set(group)|{f['to'] for r in rows for f in r['fields']})
    archive=next(f for f in index(active)['0x2698000']['fields'] if f['offset']==0x4c5)
    assert (archive['to'],archive['class'])==('0x231bc30','other')
    comparison['source_positions']={k:target.location(int(v,16)) for k,v in gains.items()}
    print('historical',comparison['historical']['change'],'overlap',comparison['storage']['change'])
    print('full',totals(rows))
    print('existing Storage',totals(original),'same starts in group',totals(overlap))
    return comparison


COMMIT='cdc638f715abe2378369fee274786954228f2b12'
GROUP=work/'RE-009-i3910-storage-checkpoint-group'
def incoming():
    import subprocess, os
    p=GROUP/'records.json'
    if p.is_file() and sha256(p.read_bytes()).hexdigest()==INCOMING:
        return read(p,INCOMING)
    out=subprocess.check_output(['git','show',COMMIT+':'+str(p)], env=dict(os.environ,GIT_NO_LAZY_FETCH='1'))
    assert sha256(out).hexdigest()==INCOMING
    return json.loads(out)
