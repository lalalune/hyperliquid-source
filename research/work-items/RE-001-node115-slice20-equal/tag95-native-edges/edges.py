"""Static comparison of both complete bodies with a common end address."""
import json, runpy, struct, subprocess as sp, sys
from pathlib import Path
from collections import Counter

family = Path(__file__).resolve().parents[1]
r = runpy.run_path(str(family/'tag95-records/replay.py'))
data,sha,md = (r[k] for k in ('data','sha','md'))
print(r['digest'],r['cs'].__version__)
obj = Path(sys.argv[1])
def lines(*args):
    return sp.check_output(args,text=True).splitlines()

def section(name):
    out = obj.with_suffix('.raw')
    sp.check_call(['objcopy','-O','binary','-j',name,obj,out])
    return out.read_bytes()

def fields(name):
    return [s.split() for s in lines('objdump','-r','-j',name,obj) if 'R_X86' in s]

row, = [s for s in lines('objdump','-t',obj) if ' F ' in s and '4same' in s]
off,_,_,name,size,label = row.split()
raw = section(name)
if not (int(off,16)==0 and len(raw)==int(size,16)==1619):
    raise AssertionError()
prior, = [json.loads(s) for s in (family/'tag95-native/offline.log').read_text().splitlines()
          if s.startswith('{') and json.loads(s).get('va')==hex(r['start'])]
if not (raw.hex()==prior['compiler_hex']):
    raise AssertionError()
frames = lines('readelf','-wf',r['node'])
relocs = lines('readelf','-Wr',r['node'])
def fde(va,end):
    line, = [s for s in frames if f'pc={va:016x}..{end:016x}' in s]
    print(line)
def relative(slot):
    line, = [s for s in relocs if s.startswith(f'{slot:016x} ')]
    if not ('R_X86_64_RELATIVE' in line):
        raise AssertionError()
    print(line)
    return int(line.split()[-1],16)
def body(va,end):
    return data[va-4096:end-4096]
def rip(i):
    if not (i.reg_name(i.operands[-1].mem.base)=='rip'):
        raise AssertionError()
    return i.address+i.size+i.disp
fde(r['start'],r['end'])
windows = json.loads(Path('research/byte-windows.json').read_text())['windows']
def dependency(slot,symbol):
    addr = relative(slot)
    w, = [w for w in windows if w['start']==addr and w['target']=='node115']
    if not (w['label'].endswith(symbol)):
        raise AssertionError()
    fde(addr,w['end'])
    s = w['source']
    linked = Path(s['path']).read_bytes()[s['offset']:s['offset']+s['length']]
    if not (linked==body(addr,w['end']) and sha(linked)==s['body_sha256']==w['target_body_sha256']):
        raise AssertionError()
    print(w['id'],w['label'],hex(addr),linked.hex(),sha(linked))
    return list(md.disasm(linked,addr))
refs = fields(name)
if not (len(refs)==8):
    raise AssertionError()
unwrap = dependency(0x64df830,refs[1][2].split('-')[0])
if not (unwrap[-1].mnemonic=='call' and rip(unwrap[-1])==0x64df730):
    raise AssertionError()
dependency(0x64df730,'4core9panicking5panic')
msg = rip(unwrap[-3])
print(hex(msg),data[msg:msg+unwrap[-2].operands[1].imm])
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

end = r['end']
base = end-len(raw)
linked = bytearray(raw)
placements = []
for j,(pos,kind,sym) in enumerate(refs):
    field = int(pos,16)
    if not (sym.endswith('-0x0000000000000004') and raw[field:field+4]==bytes(4)):
        raise AssertionError()
    if j%2==0:
        if not (kind=='R_X86_64_PC32'):
            raise AssertionError()
        sec = sym.split('-')[0]
        if not (fields(sec)==[['0000000000000000','R_X86_64_64','.rodata.str1.1']]):
            raise AssertionError()
        record = section(sec)
        if not (record[:8]==bytes(8)):
            raise AssertionError()
        print(sec,record.hex())
        dest = locs[record]
    else:
        if not (kind=='R_X86_64_GOTPCREL' and sym==refs[1][2]):
            raise AssertionError()
        dest = 0x64df830
    placements.append((field,kind,sym,hex(dest)))
    struct.pack_into('<i',linked,field,dest-(base+field+4))

target = r['target']
if not (linked[-64:]==target[-64:]):
    raise AssertionError()
print('target error suffix',target[-64:].hex())
print(json.dumps(dict(label=label,component='l1-shared',dependency=None,uses='rust-alloc and rust-core',
    target_sha256=r['digest'],va=hex(r['start']),target_size=len(target),target_body_sha256=sha(target),
    source_sha256=prior['source_sha256'],size=len(raw),compiler_hex=raw.hex(),compiler_sha256=sha(raw),
    placement_base=hex(base),section_offset=0,fields=placements,raw_equal=raw==target,
    placed_equal=linked==target,comparison_mode='extent-mismatch',masks=[],
    suffix_va=hex(end-64),suffix_offset=len(raw)-64,suffix_size=64,
    suffix_raw_equal_bytes=sum(a==b for a,b in zip(raw[-64:],target[-64:])),
    suffix_placed_equal_bytes=64)))
t = r['decode'](target)
# Only adjust the evaluator's PC origin. The end check remains identical.
r['decode'].__globals__['start'] = base
s = r['decode'](bytes(linked))
def incoming(code):
    edges = [(hex(pc),op,hex(args[0])) for pc,(op,args,_) in code.items()
             if pc<end-64 and op.startswith('j') and args[0]>=end-64]
    print(edges)
    return [(op,dest) for _,op,dest in edges]
if not (incoming(t)==incoming(s)):
    raise AssertionError()
def replay(code,start):
    r['decide'].__globals__['start'] = start
    seen = set()
    results = [r['decide'](code,a,b,img,seen) for a,b,img in r['fixtures']()]
    print(hex(start),len(seen),len(code),len(results),Counter(map(hex,results)))
    return results
expected = replay(t,r['start'])
if not (expected==replay(s,base)):
    raise AssertionError()
if not (len(expected)==2387 and len(set(expected))==6):
    raise AssertionError()
if not (len(incoming(t))==6):
    raise AssertionError()
for off,_,_,_ in placements:
    bad = linked.copy()
    bad[off] ^= 1
    if not (bad[-64:]!=target[-64:]):
        raise AssertionError()
    print('detected placement',hex(off))
for record in locs:
    for j in (8,16,20):
        bad = bytearray(record)
        bad[j] ^= 1
        if not (bytes(bad) not in locs):
            raise AssertionError()
        print('detected location',hex(locs[record]),j)
# Invert each of the four conditionals with distinct destinations.
checked = set()
for pc,(op,args,nxt) in s.items():
    if pc>=end-64 or op not in ('jne','je') or args[0]<end-64 or args[0] in checked:
        continue
    bad = linked.copy()
    if not (bad[pc-base:pc-base+2] in (b'\x0f\x84',b'\x0f\x85')):
        raise AssertionError()
    bad[pc-base+1] ^= 1
    alt = r['decode'](bytes(bad))
    for j,(a,b,img) in enumerate(r['fixtures']()):
        if r['decide'](alt,a,b,img,set())!=expected[j]:
            print('detected branch',hex(pc-base),j)
            checked.add(args[0])
            break
if not (len(checked)==4):
    raise AssertionError()
