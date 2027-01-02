from pathlib import Path
import hashlib, json, subprocess

if not (__debug__):
    raise AssertionError()
base = Path('research/work-items/RE-010-node115-agent-approval')
agent = bytes(range(61,81)).hex()
old = '4a'*20
clock = '1970-01-01T00:00:17.123'
cases, results = [], []

def add(i, r):
    raw = r['name'] or ''
    if raw.endswith('valid_until 0'):
        return  # rejected before the writer
    name = raw.split('valid_',1)[0].rstrip() if 'valid_' in raw else raw
    if name and not r['zero']:
        return
    expiry = ('1970-01-01T00:00:23.123' if 'valid_until' in raw else
              '' if 'valid_forever' in raw else '1970-01-15T00:00:17.123')
    w = r['write']
    user = r['user']
    previous = agent if w.get('primary') == 2 else old
    primary, extra, reverse = [], [], {}
    if w.get('primary'):
        primary.append([user,[clock,previous]])
        reverse[previous] = user
    if w.get('count') is not None:
        rows = []
        for j in range(w['count']):
            key = bytes([j+1]*20).hex()
            rows.append(['n0' if w.get('repeat') and j==2 else f'n{j}',clock,key])
            reverse[key] = user
        extra.append([user,rows])
    if w.get('used'):
        reverse[agent] = user if w['used']==1 else bytes(range(31,51)).hex()
    wire = [primary,extra,list(reverse.items()),[[user,[7,9]]],[]]
    packed,sec,ns = r['now']
    day = {0xf6401a:719163,0x7fffd6de:95745399}[packed]
    cases.append('\t'.join(map(str,[user,day,sec,ns,name,int(not r['zero']),expiry,
                                    json.dumps(wire,separators=(',',':'))]))+'\n')
    e = r['expected']
    results.append((i,[e['code'] or 0x1a2,e['limit'],e['primary'],e['extras'],e['pending'],e['owners']]))

for i,line in enumerate((base/'writes.jsonl').read_text().splitlines()):
    add(i,json.loads(line))
data = ''.join(cases).encode()
out = subprocess.check_output(['work/shared-primary'],input=data)
actual = list(map(json.loads,out.splitlines()))
for (i,want),got in zip(results,actual,strict=True):
    if not (got==want):
        raise AssertionError((i,got,want))
    print(i,got[0],hashlib.sha256(json.dumps(got).encode()).hexdigest())
# Perturb real probe inputs, leaving the expected outputs fixed.
changed = []
for i,field,value in [(1,5,'0'),(1,6,''),(7,2,'18'),(43,4,'')]:
    j = next(j for j,(k,_) in enumerate(results) if k==i)
    fields = cases[j].split('\t')
    fields[field] = value
    changed.append((j,'\t'.join(fields)))
j = next(j for j,(k,_) in enumerate(results) if k==18)
changed.append((j,cases[j].replace(agent,old)))
for j,case in changed:
    altered = json.loads(subprocess.check_output(['work/shared-primary'],input=case.encode()))
    if not (altered != results[j][1]):
        raise AssertionError()
    print('changed',results[j][0],altered)
print(json.dumps(dict(compared=len(actual),differences=0,controls=len(changed),
                      inputs=hashlib.sha256(data).hexdigest(),outputs=hashlib.sha256(out).hexdigest())))
