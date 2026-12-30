"""MIT. RE-008 #3928. Trace both cold reserve exits in the signer archive."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

prior = Path(__file__).resolve().parent.parent / 'signer-payload-writers'
with contextlib.redirect_stdout(io.StringIO()) as log:
    w = runpy.run_path(str(prior/'check.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
v, node, std, env = (w[k] for k in ('v','node','obj','env'))
print('RE-008 #3928 #115', v['old']['DIGEST'], 'std', v['sha'](std.stream.getvalue()))
alloc = env['member']('alloc')
grow, error, repeat = w['refs']
assert error[3] == repeat[3] and 'finish_grow' in grow[3]
counts = []
objects = {}

def walk(obj, name, addr, plan):
    sec = obj.get_section_by_name('.text.'+name) or env['section'](obj,name)
    raw = sec.data()
    refs = v['relocs'](obj,sec.name)
    print(hex(addr),sec.name,raw.hex(),refs)
    fields = []
    for (p,k,b,s),(dest,label,entry) in zip(refs,plan,strict=True):
        assert b == -4 and label in s
        if entry is None:
            assert k == 2 and raw[p-2] == 0x8d
        else:
            assert k == 9 and raw[p-2:p] == b'\xff\x15'
            env['slot'](dest,entry)
        fields.append((p,dest))
    target = node.read(addr,len(raw))
    env['compare']('placed',addr,env['placed'](raw,addr,fields))
    for i,(p,dest) in enumerate(fields):
        bad = fields.copy()
        bad[i] = p,dest+1
        assert env['placed'](raw,addr,bad) != target
    counts.append((sum(x==y for x,y in zip(raw,target)),len(raw)))
    print('raw',counts[-1])
    v['ranges'][name] = (addr,len(raw))
    objects[name] = obj
    return [r[3] for r in refs]

walk(std,grow[3],0x5c8b9f0,[
    (0x64df580,'_rjem_rallocx',0x635a790),(0x64df588,'_rjem_realloc',0x635a7a0),
    (0x64df590,'_rjem_mallocx',0x63577f0),(0x64df480,'_rjem_malloc',0x6355830)])
overflow, fail = walk(alloc,error[3],0x141e264,[
    (0x64df6b0,'capacity_overflow',0x141e280),(0x64df490,'handle_alloc_error',0x141e251)])
handler, = walk(alloc,fail,0x141e251,[(0x64df6a8,'alloc_error_handler',0x5c827a0)])
walk(std,handler,0x5c827a0,[(0x64ec700,'rust_oom',0x5c9af00)])
msg, loc, panic = walk(alloc,overflow,0x141e280,[
    (0x456d73,'.rodata.',None),(0x63f3cf0,'.data.rel.ro.',None),
    (0x64df6b8,'panic_fmt',0x1680e80)])
frames = node.fdes()
for name in objects:
    print(frames[v['ranges'][name][0]])
ref, = v['relocs'](alloc,loc)
print(ref)
assert ref[:3] == (0,1,0)
env['slot'](0x63f3cf0,0x44a7ae)
for key,addr in [(msg,0x456d73),(loc,0x63f3cf0),(ref[3],0x44a7ae)]:
    data = alloc.get_section_by_name(key).data()
    print(key,len(data),data)
    env['compare']('data',addr,data)
assert struct.unpack("<QQII",alloc.get_section_by_name(loc).data()) == (0,80,28,5)
assert node.read(0x141e251,15) == node.read(0x5c827a0,15)
assert node.read(0x141e251,19) != node.read(0x5c827a0,19)
print("two 19-byte shims identical prefix, reject swapped placed bodies")
print('PASS',len(objects),'FDEs raw',sum(a for a,b in counts),'placed',sum(b for a,b in counts))
