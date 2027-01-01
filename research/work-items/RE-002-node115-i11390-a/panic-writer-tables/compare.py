"""Follow the default panic hook through both io::Write vtables."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from runpy import run_path

prior = Path(__file__).resolve().parent.parent/'adapter-sinks'
with redirect_stdout(StringIO()) as log:
    env = run_path(str(prior/'compare.py'))
require, digest, compare, body, section, place, indirect, linked, delta = (
    env[k] for k in 'require digest compare body section place indirect linked delta'.split())
node, sections, rel, area, base, ctx, matches, unique, dyn = (
    env[k] for k in 'node sections rel area base ctx matches unique dyn'.split())
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 Linux x86-64 #115',digest(node),'sinks',digest(log.getvalue().encode()))
bindings = env['bindings'].copy()
for pc in (0x1680e80,0x1680cab):
    bindings[linked(pc,'sysroot-call')] = (9,indirect(pc))
slot, = ctx['slots']['writev']
bindings['writev'] = (9,slot)
print('IMPORT writev',hex(slot))
for a,(i,name) in env['tables'].items():
    bindings[i] = (2,a)
ro = ctx['ro']
for group in ([2823,2828,2841,2846],[3153,3162,3165]):
    text = b''.join(sections[i].data() for i in group)
    require(ro.data().count(text)==1)
    a = ro['sh_addr']+ro.data().index(text)
    print('CONTEXT',hex(a),text.hex())
    for i in group:
        bindings[i] = (2,a)
        a += len(sections[i].data())
anchor = ctx['location'](3170)
for j,i in enumerate([3168,3166,3163],1):
    bindings[i] = (2,unique(i,matches(i) & {anchor-24*j}))
bindings[2829] = (2,unique(2829,matches(2829) & {bindings[2826][1]+48} & {bindings[2831][1]-24}))
hook, closure = 0x5c9b059,0x5c8116c
edges = [(r['r_offset'],ctx['symbol'](r)['st_shndx'],r['r_info_type'],r['r_addend'])
         for r in rel[1331].iter_relocations() if ctx['symbol'](r)['st_shndx'] in (3244,3248,483)]
require(edges==[(135,3244,2,-4),(148,483,4,-4),(195,3248,2,-4),(204,483,4,-4)])
for i in (1331,483):
    require('default_hook' in sections[i].name)
    print('OBJECT XREF',sections[i].name,sections[i].data().hex())
print('HOOK EDGES',edges)
for pc in (hook,closure):
    require(len(body(pc))==355)
    print('XREF BODY',hex(pc),body(pc).hex())
for off,code in [(15,'4989d7'),(148,'498b4748'),(187,'ffd0'),(203,'498b4748'),
                 (242,'ffd0'),(285,'41ff5748')]:
    compare(body(closure)[off:off+len(code)//2],bytes.fromhex(code),[0,-1])
require(sections[2657].data()==sections[2710].data())
require(sections[3244].data()!=sections[3248].data())
fields = 0
for i,a,load,call in [(3244,0x64c3888,121,136),(3248,0x64c38d8,200,211)]:
    compare(body(hook)[load:load+7],bytes.fromhex('488d15')+delta(a-hook-load-7),[0,3])
    compare(body(hook)[call:call+5],b'\xe8'+delta(closure-hook-call-5),[0,1])
    raw = sections[i].data()
    require(len(raw)==80)
    compare(area[a-base:a-base+80],raw,[0,8,16,72])
    entries = sorted((x,t,v) for x,t,v in dyn if a<=x<a+80)
    slots = sorted(rel[i].iter_relocations(),key=lambda r:r['r_offset'])
    require(len(entries)==len(slots)==(7 if i==3244 else 8))
    print('TABLE',hex(a),i,raw.hex(),entries)
    for r,(x,t,pc) in zip(slots,entries):
        require((r['r_offset'],r['r_info_type'],r['r_addend'],t)==(x-a,1,0,8))
        j = section(r)
        obj = sections[j].data()
        target = body(pc)
        print('SLOT',x-a,j,hex(pc),sections[j].name)
        if j in (144,2229):
            require(obj!=target)
            print('OBJECT NEGATIVE',j,obj.hex(),target.hex())
            if j==2229:
                require(sections[j].name.endswith(linked(pc,'sysroot-thin')))
            else:
                require((len(obj),len(target))==(24,21))
                linked(pc,'json-allocator-cleanups')
        elif j in rel:
            fields += place(pc,j,bindings)
        else:
            compare(target,obj,[0,-1])
            ctx['frame'](pc,j)
            print('RAW',hex(pc),obj.hex())
        if x-a==72:
            other = 2831 if i==3244 else 2837
            require(target[36:40]!=delta(bindings[other][1]-pc-40))
            require(target[56:65].hex()=='84c974204885c0752a')
require(fields==47)
print('PASS 15 slots, 13 direct object matches, 2 linked matches, 47 fields, swapped sink and byte controls')
