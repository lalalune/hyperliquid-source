import contextlib, io, json, runpy, subprocess
from pathlib import Path

assert __debug__
with contextlib.redirect_stdout(io.StringIO()):
    prior = runpy.run_path(str(Path(__file__).parent.parent/'approval-write/check.py'))
root, wire, data = (prior[k] for k in ('root','wire','data'))
def records(file):
    return list(map(json.loads,(root/file).read_text(encoding="utf-8").splitlines()))

def raw(name):
    return '-' if name is None else name.encode().hex()

def compare(rows, wants, label):
    lines = subprocess.check_output(['work/raw-agent'],input=data(rows)).decode().splitlines()
    for i,(line,want) in enumerate(zip(lines,wants,strict=True)):
        assert line.rstrip()==want.rstrip(),(label,i,line,want)
        print(label,i,line.rstrip())

rows, wants = [], []
for r in records('cases.jsonl'):
    d,s,n = r['now']
    day = {0xf6401a:719163,0xfa03c4:730179,0x7fffd6de:95745399}[d]
    user = r['user']
    pending = [[user if r['pending']==1 else 'aa'*20,[]]] if r['pending'] else []
    rows.append([user,day,s,n,raw(r['name']),'00'*20 if r['zero'] else prior['key'],
                 int(r['collision']>0),0,wire([[],[],[],[],pending])])
    e = r['expected']
    wants.append(str(e['code']) if 'code' in e else
                 ' '.join([e['kind'],raw(e['label'] or ''),*map(str,e['deadline'] or [])]))
assert len(rows)==407
compare(rows,wants,'entry')
for i,col,value in [(18,4,raw('x')),(24,4,raw('xvalid_forever')),(140,4,raw('valid_until23122')),(200,6,0)]:
    changed=rows[i].copy()
    changed[col]=value
    out=subprocess.check_output(['work/raw-agent'],input=data([changed])).decode().strip()
    assert out!=wants[i].strip(),i
    print('changed',i,col,out)

# Reuse only initial and final table encoding, replacing both parsed fields.
writes=[]
for r,row in zip(records('writes.jsonl'),prior['cases'],strict=True):
    assert not r['collision']
    writes.append([*row[:4],raw(r['name']),row[5],0,*row[7:]])
compare(writes,['%d %d'%tuple(v) for v in prior['results']],'state')
print(json.dumps(dict(entries=len(rows),states=len(writes),changed=4,mismatches=0)))
