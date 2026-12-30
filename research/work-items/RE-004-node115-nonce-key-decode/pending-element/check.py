import capstone as cs
import hashlib, itertools, json, subprocess, sys
from pathlib import Path

print(cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
elf = Path(sys.argv[1]).read_bytes()
code = {}
for line in Path("work/removal-fdes").read_text(encoding="utf-8").splitlines():
    print(line)
    lo, hi = [int(x,16) for x in line.split("pc=")[1].split("..")]
    body = elf[lo-4096:hi-4096]
    print(hex(lo),len(body),hashlib.sha256(body).hexdigest())
    for i in md.disasm(body,lo):
        code[i.address] = (i.mnemonic,i.op_str)
        if lo in (0x243d6e0,0x1e3e040) or (lo == 0x1e3c060 and
            i.mnemonic.startswith(("j","call","cmp","test","dec","inc")) or
            0x1e3c24b <= i.address <= 0x1e3c290 or 0x1e3c339 <= i.address <= 0x1e3c41c):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    assert i.address + i.size == hi
for pc,dst in [(0x1dd1300,0x1e3c060),(0x1e3c156,0x1dbe700),(0x1e3c221,0x1dbe700),
               (0x1e3c28b,0x1e3e180),(0x1e3c302,0x1dbe700),(0x1e3c329,0x1e3e040),
               (0x1e3e113,0x26f99a0),(0x1e3c3bf,0x1d77cf0),(0x1e3c41c,0x243d6e0),
               (0x1e3c523,0x1d77cf0)]:
    assert code[pc] == ('call',hex(dst))
    print(hex(pc),elf[pc-4096:pc-4091].hex(),hex(dst))
assert code[0x1e3e0c8] == ('cmp','r8b, 0x22')
assert code[0x1e3c344] == ('je','0x1e3c382')
assert code[0x243d75d] == ('mov','edx, 0x14')
assert code[0x243d7d4] == ('jmp','0x243d802')
assert [code[x][0] for x in (0x243d784,0x243d794,0x243d7a6)] == ['setg','seta','seta']

def item(row):
    k,a,b,c = row
    return f'["{k:040x}","{a}/{b}/{c}"]'

def result(n, rows):
    return str(n)+''.join(f' {k}:{a}/{b}/{c}' for k,a,b,c in rows)

queries, expected = [], []
def add(t,want,m=0,d=3):
    queries.append(f'{m} {d} {t}\n')
    expected.append(want)

# The native search tests equality before descending. Reconstruct order
# using the three condition codes over the raw little-endian words.
def rank(row, flip=-1):
    key,*words = row
    return (key.to_bytes(20,'big'), *[int.from_bytes((v & 0xffffffff).to_bytes(4,'little'),
            'little',signed=(code[pc][0]=='setg') != (i==flip))
            for i,(pc,v) in enumerate(zip((0x243d784,0x243d794,0x243d7a6),words))])

rows = list(itertools.product([0,255],[-2**31,-1,1,2**31-1],[0,2**32-1],[0,2**32-1]))
changed = [0]*4
for x,y in itertools.product(rows,repeat=2):
    t = '['+item(x)+','+item(y)+']'
    ordered = sorted({x,y},key=rank)
    add(t+'!',result(len(t),ordered))
    for j in range(3):
        changed[j] += sorted({x,y},key=lambda r:rank(r,j)) != ordered
    changed[3] += x==y
t='['+','.join(map(item,rows[::-1]))+']'
add(t,result(len(t),sorted(rows,key=rank)))
for m,d in itertools.product(range(256),repeat=2):
    err = ['Open(DepthZero)','Open(DepthOne)','Open(DepthOne)']
    add(t,err[d] if not m and d<3 else result(len(t),sorted(rows,key=rank)),m,d)
for value,err in [('0','ExpectedQuote'),('"bad"','Conversion'),('"0/1/2"','Conversion'),
                  ('"x','String(4)'),(']','Separator(TrailingComma)'),('','Separator(MissingAfterComma)')]:
    add('[["'+'0'*40+'",'+value,err)
data=''.join(queries).encode()
got=subprocess.check_output(['work/removal-probe'],input=data).decode().splitlines()
assert len(got)==len(expected)
for i,(a,b) in enumerate(zip(expected,got)):
    assert a==b,(i,a,b)
assert all(changed)
print(json.dumps(dict(comparisons=len(got),differences=0,mutants=changed,
                      inputs=hashlib.sha256(data).hexdigest(),
                      outputs=hashlib.sha256(('\n'.join(got)+'\n').encode()).hexdigest())))
