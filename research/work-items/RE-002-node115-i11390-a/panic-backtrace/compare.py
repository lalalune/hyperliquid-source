"""Resolve the default hook's switch, lock and cleanup paths."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from runpy import run_path

prior = Path(__file__).resolve().parent.parent/'panic-cursor'
with redirect_stdout(StringIO()) as log:
    env = run_path(str(prior/'compare.py'))
require, digest, compare, sections, rel, ctx, node, body, delta, tls, literal, closure = (
    env[k] for k in 'require digest compare sections rel ctx node body delta tls literal closure'.split())
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 #115',digest(node),'cursor',digest(log.getvalue().encode()))
lock, count = 0x6500080, 0x6500090
bss = env['bss']
require(bss['sh_addr']<=lock<count<=bss['sh_addr']+bss['sh_size']-8)
for a, pc in [(0x64dfe90,count),(0x64e06a8,0x5c843b0),(0x64e06b0,0x5c9f140),
              (0x64ec6a8,0x5c9d130),(0x64ec6b0,0x5ca58d0)]:
    require(ctx['writers'][a]==pc)
    print('RELATIVE',hex(a),hex(pc))
bindings = env['bindings'] | {3304:(9,0x64dfe90),1459:(9,0x64e06b0),
                              750:(9,0x64e06a8),'syscall':(9,env['syscall'])}
for i, pc in [(109,0x5c731f0),(186,0x5c74d60),(750,0x5c843b0)]:
    env['old']['place'](pc,i,bindings)
# The poison byte is four bytes past the futex word.
pc = 0x5c9d130
raw = sections[1422].data()
pred = bytearray(raw)
for r in rel[1422].iter_relocations():
    j = ctx['section'](r)
    kind,a = (2,lock) if j==3472 else bindings[j]
    k, add = r['r_offset'],r['r_addend']
    require(kind==r['r_info_type'] and pred[k:k+4]==bytes(4))
    require(add==(0 if k in (44,86) else -4))
    pred[k:k+4] = delta(a+add-pc-k)
    print('LOCK FIELD',k,j,kind,hex(a),add)
compare(body(pc),pred,range(len(raw)))
print('LOCK',hex(pc),raw.hex(),pred.hex(),'raw',sum(x==y for x,y in zip(raw,pred)))
ctx['frame'](pc,1422)
first = 0x64fe400
data = ctx['elf'].get_section_by_name('.data')
k = first-data['sh_addr']
require(0<=k<data['sh_size'] and sections[3226].data()==b'\x01')
compare(data.data()[k:k+1],sections[3226].data(),[0])
print('FIRST_PANIC',hex(first),sections[3226].data().hex())
table = 0x947e6c
fmt = literal(483,194,0x43b857)
require(literal(483,250,fmt)==fmt)
drop = 0x5c731f0
line = env['line']
unlock = 0x5c74d60
tls(closure,483,[0x64ec6a8,-1064,line,table,line,table,0x64ec6b0,fmt,drop,
                 0x64ec6b0,fmt,drop,first,literal(483,288,0x949141),drop,
                 lock,unlock,lock,unlock,bindings['_Unwind_Resume'][1]],55)
r, = [r for r in env['rows']['records'] if r['start']==closure]
src = env['blob'][r['source_offset']:][:r['end']-closure]
def starts(code, patterns):
    return [code.index(bytes.fromhex(p)) for p in patterns]


# Identify corresponding basic blocks by their format tags and cleanup.
obj = sections[483].data()
old = starts(obj,['498b442448488d4dd0c60100','498b442448488d4dd0c60101',
                  '31c08605','410fb6f64889dfe8'])
new = starts(src,['498b4748488d4dd8c60100','498b4748488d4dd8c60101',
                  '31c08605','0fb6f3488d3d'])
entries = list(rel[485].iter_relocations())
require(len(entries)==4 and sections[485].data()==bytes(16))
for i,x in enumerate(entries):
    require((x['r_offset'],x['r_info_type'],ctx['section'](x),x['r_addend'])==
            (4*i,2,483,old[i]+4*i))
image = b''.join(delta(closure+k-table) for k in new)
compare(node[table:table+16],image,range(16))
require(image[:4]!=image[4:8] and image!=b''.join(delta(closure+k-table) for k in old))
print('SWITCH',hex(table),old,new,image.hex(),[hex(closure+k) for k in new])
# GCC exception table with ULEB128 call sites and cleanup-only action.
def uleb(x):
    return bytes([x]) if x<128 else bytes([128+(x&127)])+uleb(x>>7)


def cleanup(code,landing,stop):
    start = code.index(bytes.fromhex('488d7db0e8'))
    end = stop
    sites = b''.join(uleb(n) for n in (start,end-start,landing,0,end,len(code)-end,0,0))
    return bytes.fromhex('ffff01')+uleb(len(sites))+sites+b'\0'


off, = [k for k,x in ctx['refs'].items() if ctx['symbol'](x)['st_shndx']==483]
orig = sections[ctx['section'](ctx['refs'][off+9])].data()
compare(orig,cleanup(obj,obj.index(bytes.fromhex('4989c7410fb6f6')),old[3]),[4,7])
a = ctx['frames'][closure]['lsda']
lsda = cleanup(src,src.index(bytes.fromhex('4989c60fb6f3')),new[3])
compare(node[a:a+len(lsda)],lsda,range(len(lsda)))
print('LSDA',hex(a),orig.hex(),lsda.hex())
print('PASS lock, contention, result and guard drops, switch and cleanup')
