"""Resolve the other three dynamic references to libstd adapter glue."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import iter_unpack

prior = Path(__file__).resolve().parent.parent/'stdio-adapter-tables'
with redirect_stdout(StringIO()) as log:
    env = run_path(str(prior/'compare.py'))
require, digest, compare, body, section, place, indirect, linked, delta = (
    env[k] for k in 'require digest compare body section place indirect linked delta'.split())
node, elf, sections, rel, data, writers, drop, ctx = (
    env[k] for k in 'node elf sections rel data writers drop ctx'.split())
require(log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 Linux x86-64 #115', digest(node), 'streams', digest(log.getvalue().encode()))
area = data.data()
base = data['sh_addr']
dyn = list(iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data()))


def matches(i):
    raw = sections[i].data()
    r, = rel[i].iter_relocations()
    require(len(raw)==24 and r['r_offset']==0 and r['r_info_type']==1)
    k = r['r_addend']
    n = int.from_bytes(raw[8:16],'little')
    text = sections[section(r)].data()[k:k+n]
    require(len(text)==n)
    hits = {a for a,v in writers.items() if base<=a<base+len(area)
            and area[a-base:a-base+24]==raw and node[v:v+n]==text}
    print('DATA',i,raw.hex(),text.hex(),'hits',len(hits))
    return hits


def unique(i, candidates):
    a, = candidates
    require([(x,t,v) for x,t,v in dyn if a<=x<a+24]==[(a,8,writers[a])])
    compare(area[a-base:a-base+24],sections[i].data(),[0,8,16,20])
    print('SELECT',i,hex(a),hex(writers[a]))
    return a


fail = matches(3280)
msg = unique(3280,fail & {a+24 for a in matches(3277)} & {a-24 for a in matches(3283)})
# All other copies of this panic site immediately follow the short-write error.
site = unique(3912,matches(3912)-{a+24 for a in fail})
require(sections[420].name.endswith(linked(0x5c7f850,'sysroot-call')))
index = linked(0x16817e0,'std-float')
bindings = env['common'] | {420:(4,0x5c7f850),3280:(2,msg),3912:(2,site),
                            index:(9,indirect(0x16817e0)),1724:(4,0x5ca5c70)}
for name in ['memcpy','write','__errno_location']:
    slot, = ctx['slots'][name]
    bindings[name] = (9,slot)
    print('IMPORT',name,hex(slot))
tables = {0x64c2de8:(2826,'Cursor'),0x64c2e30:(2831,'3vec3Vec'),0x64c2ec0:(2837,'unix6Stderr')}
require(sorted(a for a,t,v in dyn if t==8 and v==drop)==sorted([*tables,0x64c2e60,0x64c2e90]))
require([(k,x,y) for k,(x,y) in enumerate(zip(sections[1724].data(),sections[1727].data()))
         if x!=y]==[(54,2,1)] and len(sections[1727].data())==230)
require(body(0x5ca5c70)[53:58]==bytes.fromhex('bf02000000'))
print('REJECT',2839,'stdout',sections[1727].data()[53:58].hex(),'stderr bf02000000')
fields = 0
for a,(i,label) in tables.items():
    obj = sections[i].data()
    require(len(obj)==48 and obj==sections[2839].data())
    compare(area[a-base:a-base+48],obj,[0,8,16,24,32,40])
    entries = sorted((x,t,v) for x,t,v in dyn if a<=x<a+48)
    require([(x-a,t) for x,t,v in entries]==[(0,8),(24,8),(32,8),(40,8)])
    print('TABLE',i,hex(a),obj.hex(),entries)
    slots = sorted(rel[i].iter_relocations(),key=lambda r:r['r_offset'])
    require(len(slots)==4)
    for r,(x,t,pc),method in zip(slots,entries,['drop','write_str','write_char','write_fmt']):
        require((r['r_offset'],r['r_info_type'],r['r_addend'])==(x-a,1,0))
        j = section(r)
        if method=='drop':
            require(j==196 and pc==drop)
            continue
        require(label in sections[j].name and method in sections[j].name)
        fields += place(pc,j,bindings | {i:(2,a)})
        if method=='write_fmt':
            require(all(body(pc)[9:13]!=delta(other-pc-13) for other in tables if other!=a))
require(fields==29)
print('PASS 3 tables 12 RELATIVE 9 methods',fields,'fields, descriptor, swapped tables and byte controls')
