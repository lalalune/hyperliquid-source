import contextlib, io, json, runpy, subprocess
from pathlib import Path

if not (__debug__):
    raise AssertionError()
with contextlib.redirect_stdout(io.StringIO()):
    prior = runpy.run_path(str(Path(__file__).parent.parent/'approval-write/check.py'))
root, wire, data = (prior[k] for k in ('root','wire','data'))
def records(file):
    return list(map(json.loads,(root/file).read_text().splitlines()))

def raw(name):
    return '-' if name is None else name.encode().hex()

def compare(rows, wants, label):
    lines = subprocess.check_output(['work/raw-agent'],input=data(rows)).decode().splitlines()
    for i,(line,want) in enumerate(zip(lines,wants,strict=True)):
        if not (line.rstrip()==want.rstrip()):
            raise AssertionError((label,i,line,want))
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
if not (len(rows)==407):
    raise AssertionError()
compare(rows,wants,'entry')
for i,col,value in [(18,4,raw('x')),(24,4,raw('xvalid_forever')),(140,4,raw('valid_until23122')),(200,6,0)]:
    changed=rows[i].copy()
    changed[col]=value
    out=subprocess.check_output(['work/raw-agent'],input=data([changed])).decode().strip()
    if not (out!=wants[i].strip()):
        raise AssertionError(i)
    print('changed',i,col,out)

# Reuse only initial and final table encoding, replacing both parsed fields.
writes=[]
for r,row in zip(records('writes.jsonl'),prior['cases'],strict=True):
    if not (not r['collision']):
        raise AssertionError()
    writes.append([*row[:4],raw(r['name']),row[5],0,*row[7:]])
compare(writes,['%d %d'%tuple(v) for v in prior['results']],'state')
print(json.dumps(dict(entries=len(rows),states=len(writes),changed=4,mismatches=0)))
