"""RE-001 #11362. Static Linux #115 MessagePack authorization list replay."""
import runpy
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
prior = runpy.run_path(str(here.parent/'header-optional-quantities/replay.py'))
a, check = prior['a'], prior['check']
wave = here.parents[1]/'RE-005-node115-wave20-rmp-serde-c-census'
doc = (wave/'windows.json').read_bytes()
blob = (wave/'bodies.bin').read_bytes()
print(wave.name, a.sha(doc), a.sha(blob))
records = a.json.loads(doc)['records']
slots = {0x64df480:0x6355830,0x64df4a0:0x635de30,0x64df498:0x141e264,
         0x64df520:0x1681da0,0x642c1e0:0x43ec7e}
entries = [(r['r_offset'],r['r_info_type'],r['r_addend'])
           for r in a.elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_offset'] in slots]
if not (sorted(entries)==sorted((p,8,v) for p,v in slots.items())):
    raise AssertionError()
for p,v in slots.items():
    print('RELATIVE',hex(p),hex(v))
    if p!=0x642c1e0:
        if not (v in a.frames):
            raise AssertionError()
loc = a.elf.get_section_by_name('.data.rel.ro')
k = 0x642c1e0-loc['sh_addr']
rawloc = loc.data()[k:k+24]
if not (rawloc==struct.pack('<QQII',0,61,525,17)):
    raise AssertionError()
path = a.image[0x43ec7e:0x43ec7e+61]
if not (path.endswith(b'z_vendor/rmp-serde/src/encode.rs')):
    raise AssertionError()
print('encode.rs',a.sha(path),rawloc.hex())
plt = a.image[0x63efa50:0x63efa56]
if not (plt==b'\xff\x25'+struct.pack('<i',0x64ee178-0x63f0a56)):
    raise AssertionError()
rel = a.elf.get_section_by_name('.rela.plt')
jump, = [r for r in rel.iter_relocations() if r['r_offset']==0x64ee178]
if not (jump['r_info_type']==7):
    raise AssertionError()
if not (a.elf.get_section(rel['sh_link']).get_symbol(jump['r_info_sym']).name=='_Unwind_Resume'):
    raise AssertionError()
print('PLT',plt.hex(),'_Unwind_Resume')
write, vec = 0x2337060, 0x23372c0
for element in (write,vec):
    code = a.body(element)
    keys = [(a.ref(i),a.image[a.ref(i):a.ref(i)+7]) for i in code
            if i.mnemonic=='lea' and 'rip' in i.op_str and a.ref(i)==0x5ea958]
    if not (keys==[(0x5ea958,b'yParity')]):
        raise AssertionError()
    a.trace(i for i in code if '0x7c]' in i.op_str or 'rip' in i.op_str)

for index,v,adapter,array,element,end in [
        (11,0x2258060,0x233bc40,0x25e7940,write,0x227e2e0),
        (56,0x2262880,0x2339e80,0x25e7c10,vec,0x227e1b0)]:
    caller = a.body(adapter)
    a.trace(caller)
    if not ([i.mnemonic for i in caller if i.op_str==hex(v)]==(
        ['je','je'] if element==write else ['jne','jmp'])):
        raise AssertionError()
    key, = [i for i in caller if 'rip' in i.op_str]
    if not (key.address+key.size+key.disp==0x5eab95):
        raise AssertionError()
    if not (a.image[0x5eab95:0x5eaba6]==b'authorizationList'):
        raise AssertionError()
    a.body(array)
    a.body(end)
    r = records[index]
    k = r['source_offset']
    raw = blob[k:k+844]
    if not (r['bytes']==844 and a.sha(raw)==r['source_body_sha256']):
        raise AssertionError()
    print('extract',index,k,r['source_symbol'],a.sha(raw),raw.hex())
    ins = a.body(v,844)
    a.trace(ins)
    ix = {i.address:i for i in ins}
    plan = [array,element,element,end,0x64df480,element,vec,0x64df4a0,
            0x642c1e0,0x64df520,0x64df498,0x64df4a0,0x63f0a50]
    target = a.image[v-4096:v-4096+844]
    out = bytearray(raw)
    for f,dest in zip(r['relocations'],plan,strict=True):
        j = f['offset']
        pc = v+j+4
        i, = [i for i in ins if i.address+i.size==pc]
        kind = 2 if dest==0x642c1e0 else 9 if dest in slots else 4
        if not (i.mnemonic==('lea' if kind==2 else 'call')):
            raise AssertionError()
        if kind==4:
            if not (i.address+i.imm_offset==v+j and i.op_str==hex(dest)):
                raise AssertionError()
        else:
            if not ('rip' in i.op_str and i.address+i.disp_offset==v+j and pc+i.disp==dest):
                raise AssertionError()
        if not ((f['type'],f['width'],f['addend'])==(kind,4,-4)):
            raise AssertionError()
        if not (raw[j:j+4]==bytes(4)):
            raise AssertionError()
        struct.pack_into('<i',out,j,dest-pc)
        print('binding',hex(i.address),kind,hex(dest))
    if not (out==target):
        raise AssertionError()
    check(ix,v+0x24,'shl','rbp, 7')
    check(ix,v+0x2b,'shr','rax, 0x20')
    check(ix,v+0x67,'jne',hex(v+0x16a))
    check(ix,v+0x1e0,'lea','r13, [rsp + 0x10]')
    check(ix,v+0x228,'mov','rdx, r13')
    check(ix,v+0x23b,'cmp','eax, -1')
    check(ix,v+0x23e,'je',hex(v+0x307))
    for j in range(len(out)):
        bad = out.copy()
        bad[j] ^= 1
        if not (bad!=target):
            raise AssertionError()
    for f,dest in zip(r['relocations'],plan,strict=True):
        j = f['offset']
        wrong = write if dest==vec else vec if dest==write else dest+1
        bad = out.copy()
        struct.pack_into('<i',bad,j,wrong-v-j-4)
        if not (bad!=target):
            raise AssertionError()
    print('raw',sum(x==y for x,y in zip(raw,target)),'placed',len(out),
          'rejected 844 bit changes and 13 wrong bindings')
