"""Static #115 differential of inline and standalone value disposal."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from runpy import run_path
from itertools import product

root = Path(__file__).resolve().parents[1]
with redirect_stdout(StringIO()):
    g = run_path(str(root/'i11358-referrer-tree-growth/replay.py'))
    u = run_path(str(root/'i11358-referrer-unwind-ownership/replay.py'))
lib = u['lib']
print(lib['digest'], lib['cs'].__version__)
for off in (0x402ff8, 0x40025c, 0x10a5b88-0xca6ed8):
    u['decode'](off)
lib['frame'](0xca6ed8+0x5764c)
lib['frame'](0xca6ed8+0x469838)
inline, value, row = 0x1cdecde, 0x1c5e2e0, 0x230e5c0
ins, slots, routes = lib['ins'], lib['slots'], u['routes']
program = {}
for a,b in [(inline,0x1cdedb3),(0x1cdf604,0x1cdf686),(0x1cdf6bf,0x1cdf6da),
            (value,value+252),(row,row+39),(0x1c58ed0,0x1c58f2b)]:
    lib['show'](a,b)
    program.update({pc:g['decode'](i) for pc,i in ins.items() if a <= pc < b})
for site,pad,action in [(0x1cded34,0x1cdf604,0),(0x1cdf653,0x1cdf680,1),
                        (0x1c5e334,0x1c5e394,0),(0x1c5e3ac,0x1c5e3d6,1),
                        (0x1cdf6c7,0x1cdf6d4,1)]:
    if not (routes[site] == (pad,action)):
        raise AssertionError()
    if action:
        if not (lib['destination'](ins[pad]) == 0x1680cab):
            raise AssertionError()
if not (slots[0x64df4a0] == 0x635de30):
    raise AssertionError()
H = 1 << 63
base, sp, pending, token = 8192, 1024, 71, 9999


def trace(start, tags, head, cap, fail, code):
    # Ignore saves/restores. The suffix helper only uses caller-saved registers.
    r = {None:0,'rsp':sp,'rdi':sp+72,'rdx':pending,'r13':H+2,'rsi':head}
    mem = {sp+72:head,sp+80:512,sp+96:cap,sp+104:base,sp+112:len(tags),
           sp+264:head,0x64df4a0:slots[0x64df4a0]}
    for j,t in enumerate(tags):
        mem[base+88*j] = t
        mem[base+88*j+8] = 40000+1024*j
    zero = overflow = carry = less = False
    pc, back, events = start, None, []

    def addr(x):
        b,i,s,d = x
        return r[b]+r[i]*s+d

    def get(x):
        if isinstance(x,int):
            return x
        return r[x] if isinstance(x,str) else mem[addr(x)]

    for _ in range(1000):
        if pc == 0x1cdeb80:
            if not (r['rdx'] == pending):
                raise AssertionError()
            return events
        site = pc
        op,args,w,pc = code[site]
        r['rip'] = pc
        if op in ('push','pop','nop'):
            continue
        if op == 'ret':
            if back is None:
                return events
            pc,back = back,None
            continue
        a = args[0]
        if op in ('je','jne','jo','jae','jb','jl','jbe'):
            if {'je':zero,'jne':not zero,'jo':overflow,'jae':not carry,
                'jbe':carry or zero,'jb':carry,'jl':less}[op]:
                pc = a
            continue
        if op in ('call','jmp'):
            dest = get(a)
            if dest == row:
                if not (back is None and op == 'call'):
                    raise AssertionError()
                back,pc = pc,row
                continue
            if dest == 0x2474870:
                events.append(('map',r['rdi']))
                if r['rdi'] == base+88*fail+8:
                    pc,action = routes[site]
                    if not (not action):
                        raise AssertionError()
                    r['rax'] = token
                    continue
            elif dest == 0x635de30:
                events.append(('free',r['rdi'],r['rsi'],r['rdx']))
            elif dest == 0x1c58ed0:
                if not (r['rdi'] == sp+240 and mem[sp+264] == pending):
                    raise AssertionError()
                saved = r['rbx']
                back,pc = pc,dest
                continue
            elif dest == 0x282b7e0:
                if not (r['rdi'] == sp+320):
                    raise AssertionError()
                events.append(('iterator',r['rdi']))
            elif dest == value:
                if not (op == 'jmp' and r['rdi'] == sp+264):
                    raise AssertionError()
                events.append(('pending',mem[r['rdi']]))
                r['rbx'] = saved
            elif dest == 0x63f0a50:
                events.append(('resume',r['rdi']))
                return events
            else:
                if not (op == 'jmp' and (dest in code or dest == 0x1cdeb80)):
                    raise AssertionError()
                pc = dest
                continue
            for reg in ('rax','rcx','rdx','rdi','rsi'):
                r.pop(reg,None)
            if op == 'jmp':
                if back is None:
                    return events
                pc,back = back,None
            continue
        if op in ('test','cmp'):
            x,y = get(a),get(args[1])
            zero = x == y if op == 'cmp' else (x & y) == 0
            less = (x^H) < (y^H)
            carry = op == 'cmp' and x < y
            overflow = False
            continue
        if op == 'neg':
            x = get(a)
            overflow,carry,v = x == H,x != 0,-x
        elif op in ('inc','dec'):
            v = get(a)+(1 if op == 'inc' else -1)
        else:
            b = args[1]
            v = {'mov':lambda:get(b),'movabs':lambda:get(b),'lea':lambda:addr(b),
                 'xor':lambda:get(a)^get(b) if a!=b else 0,
                 'imul':lambda:get(b)*get(args[2]),'add':lambda:get(a)+get(b),
                 'shl':lambda:get(a)<<get(b),'sub':lambda:get(a)-get(b)}[op]()
        v %= 1 << (8*w)
        if op in ('inc','dec'):
            zero = v == 0
        if isinstance(a,str):
            r[a] = v
        else:
            mem[addr(a)] = v
    raise AssertionError('no exit')


def check(tags,head,cap,fail,code):
    want = []
    if head not in (H,H+1):
        if head:
            want.append(('free',512,head,0))
        for j,t in enumerate(tags):
            if t == H:
                want.append(('map',base+88*j+8))
            elif t:
                want.append(('free',40000+1024*j,t*32,0))
        if cap:
            want.append(('free',base,88*cap,0))
    for start in (inline,value):
        actual = trace(start,tags,head,cap,fail,code)
        suffix = [] if fail < 0 else ([('iterator',sp+320),('pending',pending)] if start == inline else [])+[('resume',token)]
        if tags == (H,0,3,H) and head == 17 and cap == 7 and code is program:
            print(hex(start),fail,actual)
        if not (actual == want+suffix):
            raise AssertionError((hex(start),actual,want,suffix))
    return want


counts = [0,0]
for n in range(5):
    for tags in product((0,3,H),repeat=n):
        for head in (0,17,H,H+1):
            for cap in (n,n+3):
                for fail in [-1]+[i for i,t in enumerate(tags) if t == H and head < H]:
                    events = check(tags,head,cap,fail,program)
                    counts[fail >= 0] += 1
                    if tags == (H,0,3,H) and head == 17 and cap == 7:
                        print(tags,head,cap,fail,events)
print('paired normal, single failure',counts)
for site in (0x1cded40,0x1cded5d,0x1cdf60c,0x1cdf641,0x1cdf627,0x1c5e3a5,
             0x230e5ce,0x230e5db,0x1c5e3bf,0x1c58ee2,0x1c58ef7):
    data = bytearray(ins[site].bytes)
    data[-1] ^= 1
    i, = lib['md'].disasm(bytes(data),site)
    try:
        check((H,0,3,H),17,7,0,dict(program) | {site:g['decode'](i)})
        check((H,0,3,H),17,7,-1,dict(program) | {site:g['decode'](i)})
    except (AssertionError,KeyError) as e:
        print('rejected',hex(site),data.hex(),i.mnemonic,i.op_str,type(e).__name__)
    else:
        raise AssertionError(hex(site))
