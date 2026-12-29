"""Static method-table and unwind edge checks on the #115 lock factory."""
import json, runpy, struct, sys
from pathlib import Path
from types import SimpleNamespace

here = Path(__file__).resolve().parent
src = here/'limits.rs'
r = SimpleNamespace(**runpy.run_path(str(here.parents[1]/'RE-012-node115-ip-prune/registry-release/replay.py')))
image,rel = r.data,r.rel
def rip(ins):
    return ins.address+ins.size+int.from_bytes(ins.bytes[-4:],'little',signed=True)
def show(ins):
    print(hex(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str)

caller = r.target(0x5649680)
factory = r.target(0x47721f0)
compute = r.target(0x4772530)
for site in (0x56496ec,0x564977a):
    show(caller[site])
    assert rip(caller[site])==0x92a82b
assert image[0x92a82b:0x92a82b+48]==b'compute_write/spawn_slow_abci_driver_apply_block'
for code,site,expected in [(caller,0x56496fb,0.05),(caller,0x5649789,0.35),
                          (compute,0x47725b7,0.02),(compute,0x477272f,0.5),(compute,0x477274d,0.25)]:
    show(code[site])
    assert struct.unpack_from('<d',image,rip(code[site]))[0]==expected
for site in (0x5649b06,0x5649b60):
    show(caller[site])
    assert rip(caller[site])==0x64e5c00 and rel[0x64e5c00]==0x47721f0
assert caller[0x5649b01].op_str=='ecx, 1' and caller[0x5649b5e].op_str=='ecx, ecx'
table = 0x64965c8
assert rip(factory[0x4772478])==table
raw_table = image[table-8192:table-8192+48]
assert raw_table==struct.pack('<6Q',0,96,8,0,0,0)
slots = [rel[table+i] for i in (0,24,32,40)]
assert slots==[0x476ff50,0x476fe80,0x4772530,0x4772530]
print(hex(table),raw_table.hex(),list(map(hex,slots)))
assert factory[0x4772201].op_str=='r15, r9' and factory[0x4772204].op_str=='r14, r8'
for addr in (0x4772201,0x4772204,0x4772353,0x4772366,0x4772478,0x477250a,0x4772512):
    show(factory[addr])
assert factory[0x477250a].op_str=='rdi, r15' and factory[0x4772512].op_str=='rdi, r14'
drop = r.target(slots[0])
shim = r.target(slots[1])
for ins,site,dest in [(factory,0x477250d,0x47708f0),(factory,0x4772515,0x47702a0),
                      (factory,0x47724e0,slots[0]),(drop,0x476fffa,0x47708f0),
                      (drop,0x476ff91,0x4766c60),(drop,0x476ffc6,0x4766c60),
                      (shim,0x476fea0,slots[2]),(shim,0x476fea8,slots[0]),(shim,0x476febe,slots[0])]:
    r.edge(ins,site,dest)
assert drop[0x476fff6].op_str=='rdi, [rbx + 0x38]'
assert rip(compute[0x4772914])==0x64e1020 and rel[0x64e1020]==0x1548bb0
assert rel[0x64df4a0]==0x635de30 and rel[0x64df4c0]==0x1680cab
for site in (0x47725ae,0x4772715,0x4772728,0x477273d,0x47728a1,0x4772914,0x477292d):
    show(compute[site])

def run(directory):
    r.build(directory,src,150,True)
    obj = r.build(directory,src,150)
    labels = [('primary limits','limits..Limits$u20$as',0x47702a0),
              ('secondary limits','limits..Limits$u20$as',0x47708f0),
              ('consume policy','vtable.shim',0x476fe80)]
    layout = {'BTreeMap':0x4766c60,'_rjem_sdallocx':0x64df4a0,'7factory28':slots[2],
              'limits..Policy$':slots[0],'_Unwind_Resume':0x63f0a50,'panic_in_cleanup':0x64df4c0}
    result,blob = r.compare(obj,labels,layout,src.read_bytes())
    result['table'] = dict(start=table,raw=raw_table.hex(),resolved=slots)
    result['negative'] = []
    for frag,pc in [('limits..Policy$',slots[0]),('7factory28',slots[2]),
                    ('drop_in_place$LT$limits..Limits$',0x47708f0)]:
        _,name,sec,raw = r.key.select([obj],frag,0)
        assert len(raw)!=len(r.body(pc))
        print(frag,len(raw),'target',len(r.body(pc)))
        result['negative'].append(dict(start=pc,symbol=name,raw=raw.hex(),target=r.body(pc).hex()))
    for row in result['records']:
        row['ownership']='rust-core'
    assert blob[:61]!=blob[61:122] and blob[:61]!=r.body(0x47708f0) and blob[61:122]!=r.body(0x47702a0)
    print('two cross-site substitutions rejected')
    return result,blob

a,b = sys.argv[1:]
result,blob = run(a)
assert (result,blob)==run(b)
(here/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
(here/'placed.hex').write_text(blob.hex()+'\n', encoding="utf-8")
