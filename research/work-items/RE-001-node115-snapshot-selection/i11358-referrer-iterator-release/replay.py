"""Static suffix disposal and two retrospective Rust PLT32 placements."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import pack
import json

parent = Path(__file__).resolve().parents[1]
m = run_path(str(parent/'i11358-referrer-tree-intake/replay.py'))
with redirect_stdout(StringIO()):
    u = run_path(str(parent/'i11358-referrer-unwind-ownership/replay.py'))
for f in (0x10a9ed0,0x1104d90,0x10a5b88,0x114f6bc):
    u['decode'](f-0xca6ed8)
ins, routes, show = (u[k] for k in ('ins','routes','show'))
start = 0x282b7e0
for a,b in [(0x1cdf1ad,0x1cdf1c7),(0x1cdf6bf,0x1cdf6d4),
            (0x1c58ed0,0x1c58f2b),(start,start+192)]:
    show(a,b)
for a,target,pad,action in [
    (0x23b5ae5,0x1cde9f0,0,0),(0x1cdf1c2,start,0,0),
    (0x1cdf6c7,0x1c58ed0,0x1cdf6d4,1),(0x1c58ee6,start,0x1c58f08,0),
    (0x1c58f18,0x1c5e2e0,0x1c58f25,1),(0x282b81d,0x2783ba0,0x282b856,0),
    (0x282b86c,0x2783ba0,0x282b89a,1),(0x282b895,0x63f0a50,0,0)]:
    if not (routes[a] == (pad,action) and u['destination'](ins[a]) == target):
        raise AssertionError()
if not (u['destination'](ins[0x282b89a]) == 0x1680cab):
    raise AssertionError()
if not (u['destination'](ins[0x282b88c]) == 0x635de30):
    raise AssertionError()
if not (u['slots'][0x64df4a0] == 0x635de30):
    raise AssertionError()

for site,op,args in [
        (0x1cdf6bf,'lea','rdi, [rsp + 0xf0]'),
        (0x1c58ed8,'movabs','r15, 0x8000000000000001'),
        (0x1c58ee2,'add','rdi, 0x50'),
        (0x1c58eeb,'cmp','qword ptr [rbx + 0x18], r15'),
        (0x1c58eef,'jbe','0x1c58ef7'),(0x1c58ef7,'add','rbx, 0x18'),
        (0x1c58f03,'jmp','0x1c5e2e0'),
        (0x1c58f0b,'cmp','qword ptr [rbx + 0x18], r15'),
        (0x1c58f0f,'ja','0x1c58f1d'),(0x1c58f11,'add','rbx, 0x18')]:
    if not ((ins[site].mnemonic,ins[site].op_str) == (op,args)):
        raise AssertionError()

ref = parent.parent/'RE-002-i3929-sysroot-peer-relocations'
record = json.loads((ref/'comparison.json').read_bytes())['records'][120]
if not ((record['start'],record['end']) == (start,start+192)):
    raise AssertionError()
source = (ref/'placed.bin').read_bytes()[53114:53114+192]
target = u['lib']['bodies'][start]
if not (sha256(source).hexdigest() == record['source_body_sha256']):
    raise AssertionError()
if not (sha256(target).hexdigest() == record['target_body_sha256']):
    raise AssertionError()
if not (record['relocations'] == [
    dict(offset=n,width=4,kind=4,addend=-4) for n in (62,141)]):
    raise AssertionError()


def compare(label,body):
    diff = [i for i,(a,b) in enumerate(zip(body,target,strict=True)) if a!=b]
    print(label,sha256(body).hexdigest(),192-len(diff),diff)
    return diff


if not (compare('prior',source) == [62,63,64,65,141,142,143,144]):
    raise AssertionError()
for f,callee in [(0x1116ea8,0x24b66c0),(0x113b57c,0x2783ba0)]:
    u['frame'](f)
    if not (len(u['lib']['bodies'][callee]) == 252):
        raise AssertionError()
    show(callee,callee+28)
    trial = bytearray(source)
    for rel in record['relocations']:
        n = rel['offset']
        if not (trial[n-1:n+4] == bytes.fromhex('e800000000')):
            raise AssertionError()
        trial[n:n+4] = pack('<i',callee+rel['addend']-(start+n))
        print(hex(callee),n,trial[n:n+4].hex(),target[n:n+4].hex())
    if not (bool(compare(hex(callee),trial)) == (callee != 0x2783ba0)):
        raise AssertionError()

decode = m['decode']
prog = {a:decode(i) for a,i in ins.items() if start <= a < start+192}


def dispose(words,fail,program):
    # Project pushes/pops away. Only ABI arguments and preserved registers matter.
    r = {None:0,'rdi':4096}
    mem = dict(zip(range(4096,4128,8),words))
    pc = start
    events = []

    def addr(v):
        b,j,s,d = v
        return r[b]+r[j]*s+d

    def read(v):
        if isinstance(v,int):
            return v
        return r[v] if isinstance(v,str) else mem[addr(v)]

    for _ in range(3000):
        site = pc
        op,args,width,pc = program[site]
        r['rip'] = pc
        if op in ('push','pop','nop'):
            continue
        if op == 'ret':
            return events
        a = args[0]
        if op == 'je':
            if zero:
                pc = a
            continue
        if op == 'jmp' and isinstance(a,int):
            pc = a
            continue
        if op in ('jmp','call'):
            if isinstance(a,tuple):
                if not (addr(a) == 0x64df4a0):
                    raise AssertionError()
                events.append(('free',r['rdi'],r['rsi'],r['rdx']))
                if op == 'jmp':
                    return events
            elif a == 0x63f0a50:
                events.append(('resume',r['rdi']))
                return events
            else:
                if not (a == 0x2783ba0):
                    raise AssertionError()
                events.append(('row',r['rdi']))
                if fail == len(events):
                    pc = routes[site][0]
                    r['rax'] = 12345
            continue
        if op in ('inc','dec'):
            v = r[a]+(1 if op == 'inc' else -1)
        else:
            b = args[1]
            if op in ('mov','movabs'):
                v = read(b)
            elif op == 'lea':
                v = addr(b)
            elif op == 'xor':
                if not (a == b):
                    raise AssertionError()
                v = 0
            else:
                x,y = read(a),read(b)
                if op in ('test','cmp'):
                    zero = (x&y)==0 if op == 'test' else x==y
                    continue
                v = {'shl':lambda:x<<y,'shr':lambda:x>>y,
                     'sub':lambda:x-y,'imul':lambda:x*y}[op]()
        r[a] = v % (1<<(8*width))
        if op == 'dec':
            zero = r[a] == 0
    raise AssertionError('no exit')


def verify(words,program):
    base,cursor,cap,end = words
    rows = [('row',p) for p in range(cursor,end,80)]
    expected = rows + ([('free',base,80*cap,0)] if cap else [])
    if not (dispose(words,None,program) == expected):
        raise AssertionError()
    for fail in range(1,len(rows)+1):
        if not (dispose(words,fail,program) == expected+[('resume',12345)]):
            raise AssertionError()
    return len(rows)


for n,capacity in [(0,0),(0,4),(65,72),(145,173)]:
    _,words = m['intake']([m['row'](i,i) for i in range(n)],capacity)
    if not (verify(words,prog) == 0):
        raise AssertionError()
    print('exhausted',n,words,dispose(words,None,prog))
for k in range(17):
    rows = [m['row'](i,i,m['end'] if i==k else m['high']) for i in range(17)]
    _,words = m['intake'](rows,23)
    if not (verify(words,prog) == 16-k):
        raise AssertionError()
    print('marker',k,words,'single failures',16-k)
    if k == 13:
        sample = words
        print('middle failure',dispose(words,2,prog))

for a,pos,d in [(0x282b7ec,-1,8),(0x282b7fb,2,1),(0x282b816,-1,8),
                (0x282b827,-1,8),(0x282b833,-1,1),(0x282b865,-1,8),
                (0x282b882,-1,1),(0x282b892,-1,8)]:
    raw = bytearray(ins[a].bytes)
    raw[pos] ^= d
    i, = u['lib']['md'].disasm(raw,a)
    try:
        verify(sample,prog | {a:decode(i)})
    except AssertionError:
        print('rejected',hex(a),raw.hex(),i.mnemonic,i.op_str)
    else:
        raise AssertionError(hex(a))
