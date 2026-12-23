"""Link both funding collector traversal branches and check panic data."""
from pathlib import Path
from hashlib import sha256
from subprocess import check_output, run
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'key-drift-pair'))
from pair import (caller,callee,deps,w,entry,defs,symbol,slots,img,metadata,
                  calls,section,data,i32,inline,sort)

objects = [caller,callee]
for i in (2,3,4):
    obj, = deps.glob(f'exch.exch.*-cgu.{i}.rcgu.o')
    objects.append(obj)
    print(obj.name,sha256(obj.read_bytes()).hexdigest())
tree = objects[2]
for va in (0x294c650,0x243c5e0,0x26d2df0):
    key, = [k for k,v in defs.items() if v==va]
    del defs[key]
    print('replace absolute',key,hex(va))
for key,value in [('unwrap_failed',slots[0x64df830]),('handle_alloc_error',slots[0x64df490]),
                  ('bulk_push',0x1cf0b40)]:
    name = symbol(tree,key,'U')
    defs[name] = value
    print('external',name,hex(value))
quick, = deps.glob('exch.base-*-cgu.5.rcgu.o.rcgu.o')
row, = [s for s in check_output(['nm','-S',quick],text=True).splitlines() if '67ca991306b5aa2a' in s]
print('excluded quicksort',row,'target',list(map(hex,img.exact_fde(0x4ec44f0))))
assert int(row.split()[1],16)==1407 and img.exact_fde(0x4ec44f0)[1]==0x4ec4a5f

expected = {
    'collector':(inline,[int(s.split()[0],16)-inline for s in
                         (w/'inline').read_text().splitlines() if s.startswith('0x22c')]),
    'sort':(sort,[0x73,0x82,0xa9,0xc4,0xe3,0xf7,0x109,0x111]),
    'filter':(0x294c650,[0xf4]),'iterator':(0x2388170,[0x1fb,0x20a]),
    'builder':(0x243c5e0,[0x14,0x8f,0xbb,0xd8,0xe0]),'insert':(0x26d2df0,[])
}
relocs = img.relative()
for ld,cmd in [('bfd',['ld']),('lld',[sys.argv[2],'-flavor','gnu'])]:
    out = w/(ld+'-tree')
    def link(layout):
        run(cmd+['--gc-sections','-T',layout,'-e',entry,*objects,'-o',out]
            + ['--defsym='+k+'='+hex(v) for k,v in defs.items()],check=True)
    print(ld)
    link(here/'tree.ld')
    print('got',section(out,'got').hex())
    symbols = check_output(['nm','-n',out],text=True).splitlines()
    for name,(a,offsets) in expected.items():
        row, = [s for s in symbols if s.startswith((f'{a:016x} T ',f'{a:016x} t '))]
        print(row,'end',hex(img.exact_fde(a)[1]))
        calls(out,a,name,offsets)
    for name,addr in [('iterator',0x214c2c),('builder',0x21b4ec)]:
        table = metadata(expected[name][0],True)[1]
        actual = section(out,name+'_lsda')
        print('LSDA',name,actual.hex())
        assert actual == data(addr,len(actual)) and actual.startswith(table)
    path = section(out,'path')
    print('path',path.hex())
    assert path==data(0x43a956,96)
    iterator = section(out,'iterator')
    for name,a,off in [('first',0x642e318,0x204),('second',0x642fbc0,0x1f5)]:
        loc = section(out,name)
        raw = data(a,24)
        print(name,hex(a),loc.hex(),raw.hex(),hex(relocs[a]))
        assert 0x2388170+off+4+i32(iterator,off)==a
        assert loc == relocs[a].to_bytes(8,'little')+raw[8:]
        assert relocs[a]==0x43a956 and int.from_bytes(loc[8:16],'little')==95
    bad = w/'move-path.ld'
    bad.write_text((here/'tree.ld').read_text().replace('0x43a956','0x43a958'))
    link(bad)
    assert section(out,'iterator')==iterator and section(out,'path')==path
    for name in ['first','second']:
        assert int.from_bytes(section(out,name)[:8],'little')==0x43a958
    print('path shift invisible in code, detected in both location pointers')
    link(here/'tree.ld')
    original = section(out,'builder')
    push = symbol(tree,'bulk_push','U')
    defs[push] = 0x4ca9df0
    link(here/'tree.ld')
    wrong = section(out,'builder')
    assert wrong != original and wrong[:143]+wrong[147:]==original[:143]+original[147:]
    assert 0x243c5e0+147+i32(wrong,143)==0x4ca9df0
    print('sibling bulk_push rejected',wrong[143:147].hex(),original[143:147].hex())
    defs[push] = 0x1cf0b40
    link(here/'tree.ld')
