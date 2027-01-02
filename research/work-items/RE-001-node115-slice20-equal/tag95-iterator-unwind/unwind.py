"""Static LSDA and frame comparison for both tag 95 iterator bodies."""
import hashlib, struct, subprocess as sp, sys
from pathlib import Path
import capstone as cs

obj = Path(sys.argv[1])
node = Path('artifacts/node/115/hl-node')
data = node.read_bytes()
sha = lambda x: hashlib.sha256(x).hexdigest()
if not (sha(data)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print(sha(data),cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)

def section(name):
    out = obj.with_suffix('.raw')
    sp.check_call(['objcopy','-O','binary','-j',name,obj,out])
    return out.read_bytes()

def rels():
    rows = sp.check_output(['objdump','-r','-j','.eh_frame',obj],text=True)
    for line in rows.splitlines():
        if 'R_X86' in line:
            print(line)
            pos,kind,sym = line.split()
            if not (kind=='R_X86_64_PC32'):
                raise AssertionError()
            yield int(pos,16),sym
rel = dict(rels())
eh = section('.eh_frame')
def pc(blob,i):
    return i+struct.unpack_from('<i',blob,i)[0]

def frame(blob,off):
    size,back,_,length = struct.unpack_from('<IIiI',blob,off)
    cie = off+4-back
    c = blob[cie:cie+32]
    print('cie',hex(cie),c.hex(),'fde',hex(off),blob[off:off+4+size].hex())
    if not (c[8:19]==bytes.fromhex('017a504c5200017810079b') and c[23:25]==b'\x1b\x1b'):
        raise AssertionError()
    if not (blob[off+16]==4):
        raise AssertionError()
    return length

def rules(path,va,size):
    rows = frames[path].split(f'pc={va:016x}..{va+size:016x}\n')
    if not (len(rows)==2):
        raise AssertionError()
    block = rows[1].split('\n\n')[0].splitlines()
    if not (block[0].split()=='LOC CFA rbx rbp r12 r13 r14 r15 ra'.split()):
        raise AssertionError()
    out = []
    for line in block[1:]:
        pos,*rule = line.split()
        print(line.rstrip())
        out.append((int(pos,16)-va,rule))
    return out

def parse(table):
    if not (table[:4]==bytes.fromhex('ffff0117') and len(table)==27):
        raise AssertionError()
    it = iter(table[4:])
    def uleb():
        x = 0
        for shift in range(0,64,7):
            b = next(it)
            x |= (b&127)<<shift
            if b<128:
                return x
        raise ValueError
    rows = [tuple(uleb() for _ in range(4)) for _ in range(4)]
    if not (not list(it)):
        raise AssertionError()
    return rows

def describe(body,va,table,r):
    ins = list(md.disasm(body,va))
    if not (ins[-1].address+ins[-1].size==va+len(body)):
        raise AssertionError()
    calls = [i for i in ins if i.mnemonic=='call']
    def state(offset):
        return [rule for pos,rule in r if pos<=offset][-1]
    for i in calls:
        print('call',hex(i.address),i.bytes.hex(),i.op_str,state(i.address-va))
        if not (state(i.address-va)==r[7][1]):
            raise AssertionError()
    print('body',len(body),sha(body),body[:14].hex(),body[-64:].hex(),'lsda',table.hex())
    result = []
    for a,n,pad,action in parse(table):
        group = [i for i in calls if a<=i.address-va<a+n]
        i, = group
        if not (action==0 and i.address-va+i.size==a+n and i.size==6):
            raise AssertionError()
        if not (not pad or body[pad:pad+2]==b'\x0f\x0b'):
            raise AssertionError()
        print('range',hex(va+a),hex(va+a+n),'landing',hex(va+pad) if pad else None)
        result.append((a-len(body),n,pad-len(body) if pad else None,action))
    if not (calls[-4].address-va==len(body)-57):
        raise AssertionError()
    return result,len(calls)

frames = {path:sp.check_output(['readelf','-wF',path],text=True) for path in (node,obj)}
tables = []
for key,caller,va,fde,fo,count in [('4same',0x4e07b61,0x4e55ff0,0x1305b1c,0x78,4),
                                   ('5order',0x4e02e2d,0x4e5c5a0,0x1305fd0,0xc8,5)]:
    call = data[caller-4096:caller-4091]
    if not (call[0]==232 and caller+5+struct.unpack_from('<i',call,1)[0]==va):
        raise AssertionError()
    print(key,hex(caller),call.hex())
    tlen = frame(data,fde)
    slen = frame(eh,fo)
    if not (pc(data,fde+8)==va):
        raise AssertionError()
    lsda = pc(data,fde+17)
    text = rel[fo+8]
    if not (key in text and rel[fo+17]=='.gcc_except_table.'+text.removeprefix('.text.')):
        raise AssertionError()
    print('lsda',hex(lsda),text)
    t = data[va-4096:va-4096+tlen]
    s = section(text)
    if not (len(s)==slen):
        raise AssertionError()
    a,b = data[lsda:lsda+27],section(rel[fo+17])
    if not (len(b)==28 and b[-1]==0):
        raise AssertionError()
    b = b[:-1]
    tables.append((a,b))
    tr,sr = rules(node,va,tlen),rules(obj,0,slen)
    if count==4:
        equality_rules = tr
    else:
        if not (equality_rules[7][1]!=sr[7][1]):
            raise AssertionError()
    if not (len(tr)==len(sr)==16 and [v for _,v in tr]==[v for _,v in sr]):
        raise AssertionError()
    shifts = [x-y for (x,_),(y,_) in zip(tr,sr)]
    print('frame PC deltas',shifts)
    if not (shifts[:8]==[0]*8 and len(set(shifts[8:]))==1):
        raise AssertionError()
    def epilogue(body,base,rows):
        begin = rows[8][0]-4
        end = rows[-1][0]
        for i in md.disasm(body[begin:],base+begin):
            if i.address>=base+end+39:
                break
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
        if not (body[end-1]==195):
            raise AssertionError()
        return body[begin:end]
    if not (epilogue(t,va,tr)==epilogue(s,0,sr)):
        raise AssertionError()
    expected = describe(t,va,a,tr)
    if not (expected==describe(s,0,b,sr) and expected[1]==count):
        raise AssertionError()
    print('raw equal',sum(x==y for x,y in zip(a,b)),'of 27','end-relative',expected)
    def aligned(table):
        return [(a-slen,n,pad-slen if pad else None,act) for a,n,pad,act in parse(table)]
    if not (aligned(b)==expected[0]):
        raise AssertionError()
    for pos in (4,6,7,9,10,12,13,15,16,18,19,20,21,23,24,26):
        bad = bytearray(b)
        bad[pos] ^= 1
        if not (aligned(bad)!=expected[0]):
            raise AssertionError()
    print('16 decoded field changes detected')
if not (tables[0][0]==tables[1][1]):
    raise AssertionError()
print('cross-pair LSDA collision, distinct FDE call counts and CFA rules')
