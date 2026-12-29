"""Check both vtables, including the merged drop glue and fmt dispatch."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from runpy import run_path
from struct import iter_unpack

root = Path(__file__).resolve().parent.parent
base = root/'stdout-write-all'
with redirect_stdout(StringIO()) as log:
    ctx = run_path(str(base/'compare.py'),run_name='__main__')
require, digest, compare, body, section, place, indirect, linked, location, delta = (
    ctx[k] for k in 'require digest compare body section place indirect linked location delta'.split())
node, elf, sections, rel, data, writers = (
    ctx[k] for k in 'node elf sections rel data writers'.split())
require(log.getvalue()==(base/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 Linux x86-64 #115',digest(node),'writer replay',digest(log.getvalue().encode()))
census = root.parent/'RE-002-node115-std-census'
fmt = 0x1680500
r, = [x for x in json.loads((census/'census.json').read_bytes())['records'] if x['start']==fmt]
k = r['source_offset']
raw = (census/'bodies.bin').read_bytes()[k:k+448]
require(r['raw_equal'] and not r['relocations'] and digest(raw)==r['source_body_sha256'])
compare(body(fmt),raw,[0x37,0x75,0xc4,0x191,0x1a9])
print('CORE',hex(fmt),r['symbol'],digest(raw),raw.hex())
for pos,code in [(0x34,'488b4e1848894da8'),(0x75,'ff55a8'),(0xc4,'ff55a8'),
                 (0x18e,'488b4618'),(0x1a9,'ffe0')]:
    require(raw[pos:pos+len(code)//2]==bytes.fromhex(code))
drop = 0x5c742f0
error = 0x5c74b90
require(sections[225].name.endswith(linked(error,'sysroot-thin')))
require(place(drop,196,{225:(4,error)})==1)
require(body(drop)[11]==0xe9)
panic = linked(0x1680b70,'std-assert')
require(sections[1766].name.endswith(linked(0x5ca5e40,'sysroot-shared-bindings')))
fmt_slot = indirect(fmt)
common = {225:(4,error),'_Unwind_Resume':(4,0x63f0a50),
          panic:(9,indirect(0x1680b70)),3887:(2,location(3887)),
          r['symbol']:(9,fmt_slot)}
targets = [(0x64c2e60,2833,0x5cab980,'StderrLock',1766,0x5ca5e40,[0x5ca5ba0,0x5cacf60,0x5cad070]),
           (0x64c2e90,2835,0x5caaba0,'StdoutLock',2539,0x5cab3b0,[0x5ca5c20,0x5cad090,0x5cad170])]
for addr,idx,caller,stream,writer,callee,methods in targets:
    t = body(caller)
    for off,dest in [(174,addr),(190,fmt_slot),(229,error),(415,error)]:
        compare(t[off:off+4],delta(dest-caller-off-4),[0])
        print('CALLER',hex(caller+off),t[off-3:off+4].hex(),hex(dest))
    obj = sections[idx].data()
    require(len(obj)==48 and obj==bytes(8)+(16).to_bytes(8,'little')+(8).to_bytes(8,'little')+bytes(24))
    offset = addr-data['sh_addr']
    compare(data.data()[offset:offset+48],obj,[0,8,16,24,32,40])
    entries = [(a,i,v) for a,i,v in iter_unpack('<QQq',elf.get_section_by_name('.rela.dyn').data())
               if addr<=a<addr+48]
    expect = [(addr+k,8,v) for k,v in zip([0,24,32,40],[drop,*methods])]
    require(sorted(entries)==expect)
    print('TABLE',hex(addr),idx,obj.hex(),entries)
    slots = {}
    for x in rel[idx].iter_relocations():
        require(x['r_addend']==0 and x['r_info_type']==1)
        slots[x['r_offset']] = section(x)
    require(sorted(slots)==[0,24,32,40] and slots[0]==196)
    bindings = common | {idx:(2,addr),writer:(9,indirect(callee))}
    count = 0
    for off,name,pc in zip([24,32,40],['write_str','write_char','write_fmt'],methods):
        i = slots[off]
        require(stream in sections[i].name and name in sections[i].name)
        count += place(pc,i,bindings)
        if off==40:
            other = 0x64c2e60+0x64c2e90-addr
            require(body(pc)[9:13]!=delta(other-pc-13))
        else:
            alt = writers[0x64c2e60+0x64c2e90-addr+off]
            require(len(body(alt))!=len(body(pc)))
    require(count==(14 if writer==1766 else 8))
print('PASS two tables, eight RELATIVE entries, 23 fields over seven bodies, swapped streams and byte controls')
