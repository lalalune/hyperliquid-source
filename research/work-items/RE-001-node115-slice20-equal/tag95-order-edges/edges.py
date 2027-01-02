"""RE-010 #3914. Adapted from the MIT tag95-native-edges comparison."""
import runpy, struct, subprocess as sp, sys
from pathlib import Path
from collections import Counter

family = Path(__file__).resolve().parents[1]
r = runpy.run_path(str(family/'tag95-order-records/replay.py'))
obj = Path(sys.argv[1])
raw, target, start, end, data, md = (r[k] for k in ('raw','target','start','end','data','md'))
name = r['section']
def lines(*args):
    return sp.check_output(args,text=True).splitlines()

def section(name):
    out = obj.with_suffix('.raw')
    sp.check_call(['objcopy','-O','binary','-j',name,obj,out])
    return out.read_bytes()

def fields(name):
    return [s.split() for s in lines('objdump','-r','-j',name,obj) if 'R_X86' in s]


relocs = lines('readelf','-Wr',r['node'])
def relative(slot):
    row, = [l for l in relocs if l.startswith(f'{slot:016x} ')]
    print(row)
    if not ('R_X86_64_RELATIVE' in row):
        raise AssertionError()
    return int(row.split()[-1],16)

if not (relative(0x64df830)==0x1680c10):
    raise AssertionError()
path = section('.rodata.str1.1')
if not (path.endswith(b'btree/navigate.rs\0')):
    raise AssertionError()
locs = {}
for va in (0x64a2068,0x64a3718):
    p = relative(va)
    record = data[va-8192:va-8192+24]
    _,length,line,col = struct.unpack('<QQII',record)
    if not (data[p:p+length]==path[:-1] and length==len(path)-1):
        raise AssertionError()
    print(hex(va),hex(p),record.hex(),path[:-1],line,col)
    locs[record] = va

def references(blob,va):
    for i in md.disasm(blob,va):
        for o in i.operands:
            if o.type==3 and i.reg_name(o.mem.base)=='rip':
                if not (i.disp_size==4 and i.disp_offset+4==i.size):
                    raise AssertionError()
                yield i.address-va+i.disp_offset,i.mnemonic,i.address+i.size+i.disp
    if not (i.address+i.size==va+len(blob)):
        raise AssertionError()

refs = fields(name)
base = end-len(raw)
linked = bytearray(raw)
observed = list(references(target,start))
if not (len(refs)==len(observed)==9):
    raise AssertionError()
for (pos,kind,sym),(off,op,dest),(src,ins,_) in zip(refs,observed,references(raw,base),strict=True):
    if not (src==int(pos,16) and op==ins and raw[src:src+4]==bytes(4)):
        raise AssertionError()
    symbol,addend = sym.split('-')
    if not (int(addend,16)==4):
        raise AssertionError()
    if kind=='R_X86_64_PC32':
        if not (op=='lea' and fields(symbol)==[['0000000000000000','R_X86_64_64','.rodata.str1.1']]):
            raise AssertionError()
        record = section(symbol)
        if not (record[:8]==bytes(8) and locs[record]==dest):
            raise AssertionError()
        print(symbol,record.hex())
    else:
        if not (kind=='R_X86_64_GOTPCREL' and op=='call'):
            raise AssertionError()
        if not ({'memcmp':0x64dfb50,'_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed':0x64df830}[symbol]==dest):
            raise AssertionError()
    struct.pack_into('<i',linked,src,dest-base-src-4)
    print('field',hex(src),hex(start+off),op,hex(dest),linked[src:src+4].hex())

def targets(blob):
    return [(op,dest) for _,op,dest in references(bytes(blob),base)]
if not (targets(linked)==[(op,dest) for _,op,dest in observed]):
    raise AssertionError()
for pos,_,_ in refs:
    bad = linked.copy()
    bad[int(pos,16)] ^= 1
    if not (targets(bad)!=targets(linked)):
        raise AssertionError()
for record in locs:
    for j in (8,16,20):
        bad = bytearray(record)
        bad[j] ^= 1
        if not (bytes(bad) not in locs):
            raise AssertionError()
print('9 redirects and 6 location mutations detected')
if not (linked[-64:]==target[-64:]):
    raise AssertionError()
print('base',hex(base),'suffix',linked[-64:].hex(),'raw',sum(a==b for a,b in zip(raw[-64:],target[-64:])))
r['decode'].__globals__['start'] = base
code = r['decode'](bytes(linked))
def incoming(c):
    edges = [(hex(pc),op,hex(args[0])) for pc,(op,args,_,_) in c.items()
             if pc<end-64 and op.startswith('j') and args[0]>=end-64]
    print(edges)
    return [(op,dest) for _,op,dest in edges]
if not (incoming(code)==incoming(r['code'])):
    raise AssertionError()
r['decide'].__globals__['start'] = base
seen = set()
def compare(a,b,image):
    return r['decide'](code,a,b,image,seen)
results = [compare(a,b,img) for a,b,img in r['ref']['fixtures']()]
if not (results==r['baseline']):
    raise AssertionError()
print('stress',len(results),Counter(map(hex,results)))
normal = []
for x,y,a,b in [*r['cases'](),*r['extra']()]:
    image = bytearray(512)
    left,_ = r['store'](image,x,a)
    right,_ = r['store'](image,y,b)
    args,_ = r['header']['evaluate'](r['header']['c'],r['header']['start'],left+right,0,set())
    l,h = (w+(0,)*(9-len(w)) for w in args)
    normal.append(compare(l,h,image))
if not (bytes(normal)==r['expected']):
    raise AssertionError()
print('ordinary',len(normal),Counter(normal),'coverage',len(seen),len(code))
