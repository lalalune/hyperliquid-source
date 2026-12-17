"""Static branch projection. No ELF instructions executed."""
from static_flow import decode, elf, ops, mask
import math, struct, sys, subprocess, random, hashlib, collections

base = 0x2d30000
decode(base+0xeb0,base+0x152e,False)

def arg(pc,i=-1):
    return ops[base+pc][2][i][0]

def constant(pc):
    end,_,args = ops[base+pc]
    reg,_,_,disp = args[-1][0]
    assert reg == 'rip'
    va = end+disp
    x, = struct.unpack_from('<d',elf,va)
    print(hex(va),x.hex())
    return x

def bits(x):
    return int.from_bytes(struct.pack('<d',x),'little')

def number(w):
    return struct.unpack('<d',w.to_bytes(8,'little'))[0]

def le(x):
    return x.to_bytes(8,'little')

assert [arg(p)[-1] for p in (0x1346,0x1359,0x1363,0x1373)] == [64,48,8,16]
assert arg(0x135e,0)[-1] == 64
assert [ops[base+p][1] for p in (0x134b,0x1355,0x136d,0x139c,0x1417,0x142a)] == [
    'inc','cmovne','jae','jns','js','jbe']
assert arg(0x136d)==base+0x1430 and arg(0x142a)==base+0x14e3
assert arg(0x1455)==0x2d32af0 and arg(0x1517)==0x24b96e0
assert [arg(p,0)[-1] for p in (0x1508,0x14ef,0x14e7,0x14fc,0x1504)] == [64,72,80,84,100]
tag = le((arg(0x1430)+arg(0x143a)) & mask)
div,cap,bias,last = map(constant,(0x137a,0x13c8,0x13e0,0x1401))
sign = 1<<63
def cvtt(x):
    return int(x)&mask if -sign <= x < sign else sign

def bound(w):
    x = number(w)/div
    raw = bits(x)
    mag = raw & arg(0x101b)
    group = ((arg(0x110e)+mag)&mask)>>arg(0x138d)
    alt = x if raw < sign and group < arg(0x13a5) else 0.
    if mag and ((raw-1)&mask) >= arg(0x1118):
        x = alt
    y = cap if cap < x else x
    low = cvtt(y)
    merged = low | (cvtt(y-bias) if low >= sign else 0)
    n = mask if y > last else merged if y >= 0 else 0
    return (((mask if n >= sign else n+n)+1)&mask) or mask

time = bytes(range(13,25))
account = bytes(range(57,77))
def project(total,w,amount,counter,key):
    count = ((counter+1)&mask) or (arg(0x134e)&mask)
    payload = tag if amount >= total or count > bound(w) else le(key)+time+account
    return le(count)+time+payload

if __name__ == '__main__':
    rng = random.Random(3908)
    inputs, outputs = [], []
    counts = collections.Counter()
    for i in range(8192):
        x = [0.,60.,120.,60.*2**63,60.*2**64,59.9999,-60.,math.inf,-math.inf,math.nan,
             float(rng.randrange(1,100000)*60)][i%11]
        w = [(bits(x)+j)&mask for j in (-1,0,1)][i//11%3] if i%7 else rng.getrandbits(64)
        n = bound(w)
        c = [0,1,n-1,n,mask,mask-1,rng.getrandbits(64)][i//33%7]
        a,b = [(1,0),(mask,sign),(sign,sign-1),(1,1),(0,mask),(mask,0)][i//231%6]
        k = rng.getrandbits(64)
        inputs.append(f'{a} {w} {b} {c} {k}\n')
        out = project(a,w,b,c,k)
        outputs.append(out.hex())
        counts['signal' if len(out)==28 else 'queue']+=1
        counts['wrap']+=c==mask
        counts['strict_quantity']+=a==b and min(c+1,mask)<=n
        counts['strict_count']+=b<a and min(c+1,mask)==n
        counts['infinite_cast']+=b<a and math.isinf(number(w)) and number(w)>0 and c>=1
    data = ''.join(inputs).encode()
    actual = subprocess.check_output([sys.argv[1]],input=data).decode().splitlines()
    assert actual==outputs, next((i,inputs[i],a,b) for i,(a,b) in enumerate(zip(actual,outputs)) if a!=b)
    assert len(counts)==6 and min(counts.values())>0
    print('matched',len(actual),hashlib.sha256(data).hexdigest(),dict(counts))
