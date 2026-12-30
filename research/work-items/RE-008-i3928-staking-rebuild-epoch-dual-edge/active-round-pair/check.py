"""MIT. RE-008 #3928. One snapshot type for writer and signer."""
from pathlib import Path
import runpy
import subprocess
import struct

here = Path(__file__).resolve().parent
writer = here.parents[1]/'RE-008-i3928-staking-snapshot-step-115'
w = runpy.run_path(str(writer/'verify.py'))
r = runpy.run_path(str(here.parent/'replay.py'))
out = Path('work/i3928/pair')
out.mkdir(parents=True,exist_ok=True)
types = (writer/'ty.rs').read_text(encoding="utf-8").replace('pub tail: [u64; 5],','pub signer: [u8; 20], pub tail: [u32; 5],')
reader = (here.parent/'probe.rs').read_text(encoding="utf-8")
def part(a,b):
    return reader[reader.index(a):reader.index(b, reader.index(a))]
types += '\nuse std::collections::{vec_deque,btree_map};\n' + part('pub enum Iter','/// 112 bytes')
probe = (writer/'probe.rs').read_text(encoding="utf-8") + '\nuse std::hint::black_box;\n'
probe += part('#[derive(Clone','/// Sorted ring') + part('/// 112 bytes','#[repr(C)]')
probe += part('impl Snapshot {','#[repr(C)]').replace('impl Snapshot {','trait Scan { fn has_signer(&self, signer: &Address) -> bool; }\nimpl Scan for Snapshot {').replace('validator.signer == *signer','validator.signer == signer.0')
probe += reader[reader.index('impl Snapshots {'):].replace('self.epoch','self.active').replace('btree_map::','std::collections::btree_map::').replace('&VecDeque','&std::collections::VecDeque')
types = types.replace('fn tree_step','pub fn tree_step').replace('fn search','pub fn search').replace('fn get','pub fn get').replace('fn iter','pub fn iter')
store = probe[probe.index('#[repr(C)]'):probe.index('#[unsafe(no_mangle)]')]
types += '\nuse std::num::NonZeroU64;\n' + store.replace('\n    ', '\n    pub ')
split = probe.index('use std::hint::black_box;')
write = probe[:split].replace(store,'').replace('use std::num::NonZeroU64;','')
read = '#![allow(dead_code)]\nuse ty::*;\n'+probe[split:]
read = read.replace('impl Snapshots {','''trait Query {
    fn at_epoch(&self, epoch: u64) -> Result<&Snapshot, UserError>;
    fn check_signer(&self, signer: &Address) -> Result<(), UserError>;
}
impl Query for Snapshots {''')
def build(source):
    result = {}
    for name,text in [('ty',types),('writer',write),('reader',source)]:
        extra = [] if name=='ty' else ['--extern','ty=libty.rlib']
        if name=='reader':
            extra += ['-Cllvm-args=--inline-threshold=75']
        (out/f'{name}.rs').write_text(text, encoding="utf-8")
        flags = [f.replace('units=16','units=4') if name=='reader' else f for f in w['FLAGS']]
        args = ['rustc','+1.95.0',*flags,f'--crate-name={name}',*extra,f'{name}.rs','-o',f'lib{name}.rlib']
        print(' '.join(args),r['sha'](text.encode()))
        subprocess.run(args,cwd=out,check=True)
        result[name] = [w['base'].Object(m) for m in w['base'].members((out/f'lib{name}.rlib').read_bytes())]
    return result

def body(objs,name):
    w['named'].__globals__['NAME'] = name
    o, = [o for o in objs if o.function(name)]
    return o.function(name)[0],w['named'](o)

node = r['Image'](Path('artifacts/node/115/hl-node'))
def compare(result):
    signer = body(result['reader'],'is_active_validator')
    snapshot = body(result['writer'],'maybe_snapshot')
    print('sizes',len(signer[0]),len(snapshot[0]), signer[1])
    w['check_bindings'](node.read(w['START'],1564),snapshot[1])
    plans = [(snapshot, w['START'],1564,[(p,k,a,s,d) for p,k,a,s,d,_ in w['PLAN']]),
             (signer,0x36c8430,838,[(190,4,-4,'binary_search_by17',0x4551810),
                                  (580,4,-4,'Iterator$GT$4next17',0x37c5530),
                                  (679,4,-4,'drop_error',0x36dae30)])]
    search,iterator,_ = signer[1]
    plans += [(body(result['reader'],search[3]),0x4551810,283,[]),
              (body(result['reader'],iterator[3]),0x37c5530,553,[
                  (526,2,-4,'',0x646ebd8),(532,9,-4,'unwrap_failed',0x64df830),
                  (541,2,-4,'',0x646aa60),(547,9,-4,'unwrap_failed',0x64df830)])]
    scores = []
    for (raw,refs),va,n,plan in plans:
        target = node.read(va,n)
        print(hex(va),len(raw),refs)
        placed = bytearray(raw)
        for (at,k,a,s),(p,kind,add,label,dest) in zip(refs,plan,strict=True):
            assert (at,k,a)==(p,kind,add) and label in s
            struct.pack_into('<i',placed,p,dest-va-p-4)
        assert placed == target, hex(va)
        for i in range(n):
            placed[i] ^= 1
            assert placed != target
            placed[i] ^= 1
        for p,_,_,_,dest in plan:
            assert raw[p:p+4] == bytes(4)
            wrong = placed.copy()
            struct.pack_into('<i',wrong,p,dest-va-p-3)
            assert wrong != target
        assert placed[:-1] != target
        print('object',raw.hex(),'target',target.hex())
        print('destinations',[hex(d) for *_,d in plan])
        scores.append((sum(x==y for x,y in zip(raw,target)),len(raw),len(plan)))
    print('raw,placed,fields',scores,'total',list(map(sum,zip(*scores))))
    return plans

print('RE-008 #3928 #115',r['DIGEST'],subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip())
r['RANGES']['writer'] = (w['START'],1564)
print(node.fdes())
w['check_slots'](node)
first = compare(build(read))
assert first == compare(build(read))
for va,data in [(0x36c8441,'488b4f58'),(0x36caba3,'48394f60'),(0x36caeca,'488b436048894358'),(0x36caee0,'48894360')]:
    print(hex(va),data)
    assert node.read(va,len(data)//2).hex()==data
bad = body(build(read.replace('self.active','self.next'))['reader'],'is_active_validator')
assert bad[0] != first[1][0][0]
print('next instead of active',len(bad[0]),bad[0][17:21].hex())
assert bad[0][17:21].hex()=='488b4f60'
print('PASS two builds and negative controls')
