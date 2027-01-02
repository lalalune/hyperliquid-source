from datetime import datetime, timedelta
from pathlib import Path
import hashlib, json, subprocess

if not (__debug__):
    raise AssertionError()
root = Path('research/work-items/RE-010-node115-agent-approval')
sha = lambda b: hashlib.sha256(b).hexdigest()
epoch = datetime(1970, 1, 1)
key = bytes(range(61,81)).hex()
clock = '1970-01-01T00:00:17.123'
cases, results = [], []

def time(words):
    if not words:
        return None
    day, sec, ns = words
    if day == 0x7fffd6de:
        if not ((sec,ns) == (86399,999999999)):
            raise AssertionError()
        return '+262142-12-31T23:59:59.999999999'
    if not (day >> 13 == 1970):
        raise AssertionError()
    return (epoch + timedelta(days=((day >> 4) & 511)-1,seconds=sec)).isoformat()+f'.{ns:09}'

def wire(value):
    return json.dumps(value,separators=(',',':'))

def add(r):
    w, user, e = r['write'], r['user'], r['expected']
    # Synthetic tables as initialized in the detached writer replay.
    old = key if w.get('primary') == 2 else '4a'*20
    main, extra, owners = [], [], {}
    if w.get('primary'):
        main = [[user,[clock,old]]]
        owners[old] = user
    if w.get('count') is not None:
        rows = []
        for j in range(w['count']):
            addr = bytes([j+1]*20).hex()
            rows.append(['n0' if j==2 and w.get('repeat') else f'n{j}',clock,addr])
            owners[addr] = user
        extra = [[user,rows]]
    if w.get('used'):
        owners[key] = user if w['used']==1 else bytes(range(31,51)).hex()
    nonce = [[user,[7,9]]]
    before = [main,extra,list(owners.items()),nonce,[]]
    m, x, p = e['primary'], e['extras'], e['pending']
    after = [ [[user,[time(m[1]),m[0]]]] if m else [],
              [[user,[[n,time(d),a] for n,a,d in x]]] if x is not None else [],
              e['owners'],nonce,[[user,[[p[0],time(p[1])]]]] if p else [] ]
    raw = r['name'] or ''
    name = raw.split('valid_',1)[0].rstrip() if 'valid_' in raw else raw
    expiry = ('' if 'valid_forever' in raw else
              epoch.isoformat() if raw.endswith('valid_until 0') else
              '1970-01-01T00:00:23.123' if 'valid_until' in raw else
              '1970-04-01T00:00:17.123' if name else '1970-01-15T00:00:17.123')
    packed, sec, ns = r['now']
    day = {0xf6401a:719163,0x7fffd6de:95745399}[packed]
    amount = 'member' if r['special']>0 else r['amount']
    cases.append([user,day,sec,ns,name,'00'*20 if r['zero'] else key,expiry,amount,wire(before),wire(after)])
    results.append([e['code'] or 418,e['limit'] or 0])

for line in (root/'writes.jsonl').read_text().splitlines():
    add(json.loads(line))
if not (len(cases)==167):
    raise AssertionError()

def data(rows):
    return ''.join('\t'.join(map(str,row))+'\n' for row in rows).encode()

exe = ['work/l1-approval']
out = subprocess.check_output(exe,input=data(cases))
for i,(line,want) in enumerate(zip(out.splitlines(),results,strict=True)):
    got = list(map(int,line.split()))
    if not (got == want):
        raise AssertionError((i,got,want))
    print(i,*got,sha(cases[i][-1].encode()))
print(sha(data(cases)),sha(out))

# The call matrix stops at the writer. Compare admission only here.
matrix = (root/'cases.jsonl').read_text().splitlines()
for i in (138,140,142,146,148,150,166,167,172,173):
    r = json.loads(matrix[i])
    if not (not r['zero'] and r['now'][:2] == [0xf6401a,17]):
        raise AssertionError()
    ms = int(r['name'].removeprefix('valid_until'))
    stamp = (epoch+timedelta(milliseconds=ms)).isoformat()
    row = cases[1].copy()
    row[3],row[6] = r['now'][2],stamp
    if r['expected'].get('code')==88:
        row[-1] = row[-2]
        expected = 88
    else:
        if not (r['expected']['kind']=='primary'):
            raise AssertionError()
        post = json.loads(row[-1])
        post[0][0][1][0] = time(r['expected']['deadline'])
        row[-1] = wire(post)
        expected = 418
    got = subprocess.check_output(exe,input=data([row])).decode().strip()
    if not (got==f'{expected} 0'):
        raise AssertionError()
    print('deadline',i,r['now'][2],ms,got)

# Mutate only inputs to the real compiled probe. Keep frozen state fixed.
for i,col,val in [(34,4,'a'),(39,4,'ë'*8),(142,4,'n0'),(152,7,'member'),(156,7,2**64-1),(42,6,'')]:
    row = cases[i].copy()
    row[col] = val
    run = subprocess.run(exe,input=data([row]),capture_output=True)
    if not (run.returncode!=0 and b'post-state 0' in run.stderr):
        raise AssertionError((i,run.stdout))
    print('rejected',i,col,repr(val))
print(json.dumps(dict(writer_states=167,deadline_checks=10,mismatches=0,rejected=6)))
