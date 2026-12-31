"""Offline whole-record compatibility review. No caller from the reference PR is installed."""
import sys, pathlib, subprocess, hashlib, json, lzma
from collections import Counter

C = '9193e3b4d1794cfd4d8673cea9f4e83745ebe3a4'
wi = pathlib.Path('research/work-items')
g = wi / 'RE-009-i3910-storage-checkpoint-group'
i = wi / 'RE-009-i3910-storage-integration'
rc = wi / 'RE-009-i3910-storage-reference-check'
m = wi / 'RE-009-i3910-marker-reference'
mf = wi / 'RE-009-i3910-marker-followup'
sys.dont_write_bytecode = True
sys.path.insert(0,str(i))
import review
from review import refs, totals, compare, verify, require

def claim(file):
    return subprocess.check_output(['git','show', C + ':' + str(file)])

def hash256(blob):
    return hashlib.sha256(blob).hexdigest()

def rowset(rows):
    found = {r['start']: r for r in rows}
    require(len(found) == len(rows),'duplicate caller')
    return found

def contrast(ours, other):
    delta = Counter()
    fields = []
    for va in other:
        if va not in ours:
            continue
        prev, test = ours[va], other[va]
        delta.update(compare(prev, test))
        for a,b in zip(prev['fields'], test['fields'], strict=True):
            if a['class'] != b['class']:
                fields.append([va,hex(b['offset']),a['class'],b['class'],b['to']])
    return dict(delta=dict(delta),diffs=fields)

def main():
    report, _, profiles, before = review.review()
    assert profiles == (i/'profiles.tsv').read_text()
    assert report['expanded'] == totals(before)
    target=refs.Target()
    assert hash256(target.elf.data) == review.BINARY
    ours=rowset(before)
    group=json.loads(claim(g/'records.json'))
    linked=json.loads(lzma.decompress(pathlib.Path(__file__).with_name('measurements.json.xz').read_bytes()))
    assert group==linked['exact']['rows']==linked['dispatch']['rows']
    old=json.loads(claim(rc/'records.json'))
    later=json.loads(claim(rc/'later.json'))
    assert claim(rc/'records.json') == (i/'baseline/extended.json').read_bytes()
    assert claim(rc/'refs.py') == (rc/'refs.py').read_bytes()
    for r in group + old + later:
        verify.check(target, r)
    # Reproduce the change on the 126 legacy windows, then review current Storage only.
    subset = set(rowset(old))
    replaced = refs.best(old + [r for r in group+later if r['start'] in subset])
    assert len(replaced)==126
    current = rowset(replaced)
    new = rowset(group)
    all_pr = {k:v for k,v in new.items() if k in ours}
    legacy = {k:v for k,v in ours.items() if k in all_pr}
    after = [all_pr.get(k,v) for k,v in ours.items()]
    markers = {k:v for k,v in all_pr.items() if k in ('0x1692ca0','0x1692ff0','0x1696b10','0x1698c00')}
    primary={k:ours[k] for k in markers}
    blind=json.loads((mf/'blind.json').read_bytes())['predictions']
    calibrated=rowset(json.loads((m/'calibrated.json').read_bytes())['records'])
    calls=[]
    for va, r in markers.items():
        for a,b,c in zip(primary[va]['fields'], r['fields'], calibrated[va]['fields'], strict=True):
            if a['class']!='position':
                continue
            key = va+'+'+hex(a['offset'])
            assert b['to']==c['to']==a['to']==blind[key]
            observed=target.location(int(b['to'],16))
            assert b['compiled']==c['compiled']=={'location':observed}
            calls.append(dict(site=key,observed=observed,primary=a['compiled']['location'],predicted_address=b['to']))
    assert len(calls)==5
    selected = [r for k,r in current.items() if r['harness']=='checkpoint-group']
    assert len(selected)==14 and len(all_pr)==15
    result = dict(node=review.BINARY, input_pr=C,
                  profiles_sha256=hash256((i/'profiles.tsv').read_bytes()),
                  review_sha256=hash256((i/'review.py').read_bytes()),
                  pr_record_sha256=hash256(claim(g/'records.json')),
                  pr_harness_tree=subprocess.check_output(['git','rev-parse',C+':'+str(g/'harness')]).decode().strip(),
                  original=totals(old),pr_reselected=totals(replaced),
                  selected_group=[r['start'] for r in selected],
                  group_full=totals(group),group_storage=totals(list(all_pr.values())),
                  current_same_starts=totals(list(legacy.values())),
                  overlaps=sorted(all_pr),changes=contrast(ours,all_pr),
                  later_row=contrast(ours,rowset(later)),
                  selected_vs_current=contrast(ours,rowset(selected)),
                  current=totals(before),apply_group_overlaps=totals(after),
                  apply_group_markers=totals([markers.get(k,v) for k,v in ours.items()]),
                  primary_markers=totals(list(primary.values())),pr_markers=totals(list(markers.values())),
                  prior_calibration=totals(list(calibrated.values())),calibration_vs_group=contrast(calibrated,markers),
                  caller_positions=calls)
    path = pathlib.Path(__file__).with_name('comparison.json')
    if len(sys.argv)>1:
        pathlib.Path(sys.argv[1]).write_text(json.dumps(result,indent=2, sort_keys=True)+'\n')
    else:
        assert result==json.loads(path.read_bytes())
    for k,v in result.items():
        if k in ('overlaps','caller_positions','selected_group','selected_vs_current'):
            continue
        if isinstance(v,dict) and 'classes' in v:
            print(k,*(f"{n}={v[n]}" for n in ['callers','bytes','fields','accepted','writable','differing','all_equal','all_equal_bytes']))
        else:
            print(k,v)

if __name__ == '__main__':
    main()
