"""Resolve the actual native payload's iterator and both panic locations."""
import hashlib, json, struct, subprocess as sp, sys
from pathlib import Path
import capstone as cs

obj = Path(sys.argv[1])
node = Path('artifacts/node/115/hl-node')
data = node.read_bytes()
def sha(b):
    return hashlib.sha256(b).hexdigest()
digest = sha(data)
if not (digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print(digest, sys.version, cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True

def lines(*args):
    return sp.check_output(args,text=True).splitlines()
def section(name):
    out = obj.with_suffix('.raw')
    sp.check_call(['objcopy','-O','binary','-j',name,obj,out])
    return out.read_bytes()
def fields(name):
    return [l.split() for l in lines('objdump','-r','-j',name,obj) if 'R_X86' in l]
def symbol(label):
    row, = [l for l in lines('objdump','-t',obj) if ' F ' in l and label in l]
    print(row)
    off,_,_,sec,size,sym = row.split()
    raw = section(sec)
    if not (int(off,16)==0 and len(raw)==int(size,16)):
        raise AssertionError()
    return sec,sym,raw

frames = lines('readelf','-wf',node)
rel = lines('readelf','-Wr',node)
def text(va,end):
    row, = [l for l in frames if f'pc={va:016x}..{end:016x}' in l]
    print(row)
    return data[va-4096:end-4096]
def relative(va):
    row, = [l for l in rel if l.startswith(f'{va:016x} ')]
    print(row)
    if not ('R_X86_64_RELATIVE' in row):
        raise AssertionError()
    return int(row.split()[-1],16)

if not (relative(0x64df4a0)==0x635de30 and relative(0x64df830)==0x1680c10):
    raise AssertionError()
text(0x635de30,0x635ded5)
text(0x1680c10,0x1680c29)
drain = 0x51dcbd0
drop = 0x53dc0b0
tree = symbol('dying_next')
glue = symbol('drop_in_place')
entry = symbol('retain_match')
edges = fields(entry[0])
for edge in edges:
    print('retain_match',*edge)
for callee in (tree,glue):
    pos, = [int(off,16) for off,kind,sym in edges if kind=='R_X86_64_PLT32'
            and sym.split('-')[0]==callee[0]]
    if not (entry[2][pos-1]==0xe8):
        raise AssertionError()
    print('direct call at',hex(pos-1),callee[1])
if not (any(s.startswith('_rjem_sdallocx-') for _,_,s in edges)):
    raise AssertionError()
path = section('.rodata.str1.1')
if not (path.endswith(b'/btree/navigate.rs\0')):
    raise AssertionError()
locations = {}
for va in (0x64a36e8,0x64a37a8):
    p = relative(va)
    raw = data[va-8192:va-8192+24]
    _,length,line,col = struct.unpack('<QQII',raw)
    if not (length==len(path)-1 and data[p:p+length]==path[:-1]):
        raise AssertionError()
    print('location',hex(va),raw.hex(),line,col,path[:-1])
    locations[raw] = va
if not (len(locations)==2):
    raise AssertionError()
sources = {f.name:sha(f.read_bytes()) for f in sorted((obj.parent/'src').glob('*.rs'))}
for (sec,label,raw),va,end,dep in [(tree,drain,0x51dcf7a,'rust-alloc'),(glue,drop,0x53dc16b,None)]:
    target = text(va,end)
    if not (len(target)==len(raw) or (dep and len(raw)==922)):
        raise AssertionError()
    base = end-len(raw)
    print('target',hex(va),target.hex())
    linked = bytearray(raw)
    places = []
    for off,kind,sym in fields(sec):
        offset = int(off,16)
        if not (sym.endswith('-0x0000000000000004') and raw[offset:offset+4]==bytes(4)):
            raise AssertionError()
        name = sym.split('-')[0]
        if kind=='R_X86_64_PC32':
            if not (fields(name)==[['0000000000000000','R_X86_64_64','.rodata.str1.1']]):
                raise AssertionError()
            record = section(name)
            dest = locations[record]
            print('compiler location',name,record.hex(),hex(dest))
            for index in (0,8,16,20):
                corrupt = bytearray(record)
                corrupt[index] ^= 1
                if not (bytes(corrupt) not in locations):
                    raise AssertionError()
        elif kind=='R_X86_64_PLT32':
            if not (name==tree[0]):
                raise AssertionError()
            dest = drain
        else:
            if not (kind=='R_X86_64_GOTPCREL'):
                raise AssertionError()
            if name=='_rjem_sdallocx':
                dest = 0x64df4a0
            else:
                if not (name.endswith('4core6option13unwrap_failed')):
                    raise AssertionError()
                dest = 0x64df830
        struct.pack_into('<i',linked,offset,dest-base-offset-4)
        places.append([offset,kind,sym,hex(dest)])
    if not (len(places)==(8 if dep else 2)):
        raise AssertionError()
    def diff(b):
        return None if len(b)!=len(target) else [i for i,(x,y) in enumerate(zip(b,target,strict=True)) if x!=y]
    print(json.dumps(dict(component='l1-shared',dependency=dep,label=label,target_sha256=digest,
        va=hex(va),placement=hex(base),target_size=len(target),size=len(raw),section=sec,offset=0,compiler_hex=raw.hex(),sources=sources,
        source_sha256=sha(raw),target_body_sha256=sha(target),placed_sha256=sha(linked),
        raw_equal=raw==target,raw_differences=diff(raw),placed_differences=diff(linked),
        relocations=places,masks=[])))
    if len(raw)==len(target): print(hex(va),'raw',len(raw)-len(diff(raw)),'placed',len(raw)-len(diff(linked)),len(raw))
    for off,_,_,addr in places:
        changed = linked.copy()
        changed[off] ^= 1
        if not (base+off+4+struct.unpack_from('<i',changed,off)[0]!=int(addr,16)):
            raise AssertionError()
        if dep:
            if not (changed!=target):
                raise AssertionError()
        print('detected field change',hex(off))
    if dep:
        import runpy, types
        r = runpy.run_path(str(Path(__file__).resolve().parents[1]/'tag95-drain/replay.py'))
        evaluator = r['project']
        project = types.FunctionType(evaluator.__code__,dict(evaluator.__globals__,start=base))
        code = {i.address:i for i in md.disasm(linked,base)}
        if not (sum(i.size for i in code.values())==len(raw)):
            raise AssertionError()
        original = r['decode'](target)
        source_seen, target_seen = set(),set()
        outputs = []
        failures = []
        for case in r['cases']():
            expected = evaluator(original,*case,target_seen)
            actual = project(code,*case,source_seen)
            if actual!=expected:
                if not (actual[0]==expected[0]==0x51dcf63 and actual[1]==expected[1] and actual[5:]==expected[5:]):
                    raise AssertionError((actual,expected))
                failures.append((case[:2],expected,actual))
            outputs.append(actual)
        print("state differences",len(failures),json.dumps(failures))
        if not (bool(failures)==(len(raw)==922)):
            raise AssertionError()
        if not (len(failures)==(11 if len(raw)==922 else 0)):
            raise AssertionError()
        for label,body,visited in [('target',original,target_seen),('compiler',code,source_seen)]:
            for pc,i in body.items():
                if pc in visited and i.mnemonic in ('mov','movups') and i.operands[0].type==3:
                    print(label,hex(pc),i.bytes.hex(),i.mnemonic,i.op_str)
        # Redirect the descended node store to the level slot cleared immediately after it.
        changed = bytearray(target)
        pos = 0x51dcd98-va
        if not (changed[pos]==8):
            raise AssertionError()
        changed[pos] = 16
        altered = r['decode'](changed)
        divergent = []
        for idx,c in enumerate(r['cases']()):
            x = evaluator(original,*c,set())
            y = evaluator(altered,*c,set())
            if x!=y:
                if not (x[0]==0x51dcf63 and x[2]!=y[2] and x[3:]==y[3:]):
                    raise AssertionError()
                divergent.append(idx)
        if not (len(divergent)==11):
            raise AssertionError()
        print('detected node-store displacement change',divergent)
        print('results',len(outputs),sha(json.dumps(outputs).encode()),'errors',
              sum(bool(o[0]) for o in outputs),'releases',sum(len(o)-13 for o in outputs)//3,
              'visited',len(source_seen),len(code),len(target_seen),len(original))
        for ins in code.values():
            if ins.mnemonic=='mov' and ins.op_str in ('esi, 0x140','esi, 0x1a0'):
                alt = linked.copy()
                alt[ins.address-base+ins.imm_offset] ^= 1
                bad = {i.address:i for i in md.disasm(alt,base)}
                if not (any(project(bad,*c,set())!=v for c,v in zip(r['cases'](),outputs))):
                    raise AssertionError()
                print('detected release mutation',hex(ins.address))
        w, = [w for w in json.loads(Path('research/byte-windows.json').read_text())['windows']
              if w['start']==va and w['target']=='node115']
        if not (w["dependency"]==dep and w["target_body_sha256"]==sha(target)):
            raise AssertionError()
        print('existing credit',w['id'])
    else:
        if not (linked!=target and linked[0xa0:]==target[0xa0:]):
            raise AssertionError()
        for i in md.disasm(linked,va):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
        if not (i.address+i.size==end):
            raise AssertionError()
        if not (places[-1][0]==0xa7 and places[-1][-1]==hex(drain)):
            raise AssertionError()
print('PASS')
