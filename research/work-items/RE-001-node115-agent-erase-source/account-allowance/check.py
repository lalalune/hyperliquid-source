import contextlib, io, runpy, subprocess, json
from pathlib import Path
from matrix import extra, t

if not (__debug__):
    raise AssertionError()
with contextlib.redirect_stdout(io.StringIO()):
    raw=runpy.run_path(str(Path(__file__).parent.parent/'raw-approval/check.py'))
rows,expected=[],[]
def tables(r):
    values=[]
    collision=r['collision']
    if collision:
        key=(bytes(20) if r['zero'] else t.AGENT) if collision>0 else t.EFFECTIVE
        values.append((key.hex(),0,0))
    children=''
    if r['child']:
        children=bytes(range(91,111)).hex()
        values.append((children,r['child'],23))
    if r['amount']:
        values.append((r['user'],r['amount'],11))
    return [r['mode'],' '.join('%s,%d,%d'%row for row in values),children]

def entry(row, accounts, e):
    hooks=e['trace'].count('overflow')
    kind=e.get('kind','reject')
    rows.append([*row[:6],*accounts,row[8],kind])
    if kind=='reject':
        expected.append(f"reject {e['code']} {hooks}")
    elif kind=='extra':
        expected.append(f"bonus {e['limit']} {hooks}")
    else:
        expected.append(f"skip {hooks}")

for row,r in zip(raw['rows'],raw['records']('cases.jsonl'),strict=True):
    entry(row,tables(r),r['expected'])
for row,r in zip(raw['writes'],raw['records']('writes.jsonl'),strict=True):
    rows.append([*row[:6],*tables(r),*row[8:]])
    e=r['expected']
    expected.append(f"write {e['code'] or 418} {e['limit'] or 0} 0")
for lanes,other,e in extra():
    row=raw['rows'][7].copy()
    row[4]=b'x'.hex()
    if not (row[0]==t.USER.hex() and row[5]==t.AGENT.hex()):
        raise AssertionError()
    values=' '.join(f'{row[0]},{v},{other}' for v in lanes)
    entry(row,[3,values,''],e)
    print(json.dumps([lanes,other,e]))
if not (len(rows)==590):
    raise AssertionError()
def run(inputs):
    return subprocess.check_output(['work/agent-account'],input=raw['data'](inputs)).decode().splitlines()
for i,(got,want) in enumerate(zip(run(rows),expected,strict=True)):
    if not (got==want):
        raise AssertionError((i,got,want))
    print(i,got)
for i,col,val in [(321,6,2),(576,7,''),(582,7,rows[574][7]),(589,7,rows[581][7])]:
    changed=rows[i].copy()
    changed[col]=val
    got=run([changed])[0]
    if not (got!=expected[i]):
        raise AssertionError((i,got))
    print('changed',i,col,got)
print(json.dumps(dict(decisions=407,writes=167,multi_map=16,bonus_checks=sum(x.startswith('bonus') for x in expected),changed=4,mismatches=0)))
