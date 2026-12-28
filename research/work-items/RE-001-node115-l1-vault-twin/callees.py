"""Resolve same-build Vault helper symbols and check the tracker in that build."""
from twin import HERE, START, ROOT, WORK, find, old, tracker, save, own, check, json, sha, uw, Counter
import helpers


def locate(folder):
    return {START:find(folder)},tracker.find(folder)[2]


def run(folder,doc):
    tracker_doc = tracker.run(folder)
    baseline = json.loads((tracker.HERE/'comparison.json').read_text(encoding="utf-8"))
    for a,b in zip(tracker_doc['records'],baseline['records'],strict=True):
        for k in ('start','end','source_hex','target_hex','sites','unwind'):
            check(json.loads(json.dumps(a[k]))==b[k],k)
    return helpers.audit(folder,tracker.im,doc)


if __name__=='__main__':
    doc = json.loads((HERE/'comparison.json').read_text(encoding="utf-8"))
    tracker.im = own.Image(own.TARGET.read_bytes())
    check(sha(tracker.im.data)==doc['sha256']==own.SHA,'digest')
    tracker.ends = {r['start']:r['end'] for r in own.fde_extents(tracker.im.data)[1] if r['section']=='.text'}
    tracker.frames = uw.load_target()
    helpers.find = locate
    first,second = [ROOT/(WORK/(n+'.path')).read_text(encoding="utf-8").strip()/'release/deps' for n in ('first','second')]
    lines,bodies = run(first,doc)
    check((lines,bodies)==run(second,doc),'repeat')
    print(own.SHA,'same-build tracker twins and ten direct helpers verified')
    print('Vault',len(lines)-1,Counter(line.split('\t')[4] for line in lines[1:]))
    save('helpers.json',(json.dumps(dict(sha256=own.SHA,bodies=bodies),sort_keys=True)+'\n').encode())
    save('helpers.tsv', ('\n'.join(lines)+'\n').encode())
