"""RE-001 #11362. Static delayed action sequence and tuple transitions."""
import importlib.util
import re
import struct
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'finish',Path(__file__).resolve().parents[1]/'borrowed-children-finish/replay.py')
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)
a = f.a
outer,seq,left,right = 0x27551c0,0x21fc220,0x2755900,0x2755c50
expected = {seq:[0x275531e],left:[0x21fc939,0x21fcc6e,0x21fcd0f],
            right:[0x21fc88c,0x21fca1e,0x21fcabf,0x21fcafd,0x21fcd4d]}
hits = {v:[] for v in expected}
for m in re.compile(b'[\xe8\xe9]').finditer(a.image,0x1418300,0x63efa00):
    p = m.start()
    dest = p+4101+struct.unpack_from('<i',a.image,p+1)[0]
    if dest in hits:
        hits[dest].append(p+4096)
if not (hits==expected):
    raise AssertionError()
ix = {}
for va,size in [(outer,1133),(seq,3888),(left,842),(right,1228),(0x282f570,92),(0x282de90,192)]:
    ins = a.body(va,size)
    a.trace(ins)
    ix.update({i.address:i for i in ins})
    if va in (left,right):
        fields = [i.disp for i in ins if '[r14' in i.op_str]
        print('record',hex(va),fields)
        if not (fields==[272,16,256,264,292,0,8]):
            raise AssertionError()
    if va==seq:
        strides = [i.address for i in ins if i.op_str=='r13, 0x148' and i.mnemonic=='add']
        if not (strides==[0x21fca35,0x21fcad6,0x21fcb20,0x21fcc85,0x21fcd26,0x21fcd70]):
            raise AssertionError()
        print('stride 328',list(map(hex,strides)))
for dest,sites in hits.items():
    for site in sites:
        a.call(ix.values(),site,dest)
for site,dest in [(0x21fca69,0x227e1b0),(0x21fca8d,0x22999e0),
                  (0x21fccb9,0x227e2e0),(0x21fccdd,0x22997f0),(0x21fcf96,0x227e2e0),
                  (0x27559fb,0x2bce570),(0x2755d56,0x2bcbbf0),
                  (0x2755c23,0x282f570),(0x2755f73,0x282de90)]:
    a.call(ix.values(),site,dest)
    a.body(dest)
for site,key in [(0x275523d,'delayed_actions'),(0x275597d,'user'),(0x27559a2,'Address'),
                 (0x27559d1,'action'),(0x2755a25,'id'),(0x282f581,'broadcaster')]:
    p = a.ref(ix[site])
    if not (a.image[p:p+len(key)]==key.encode()):
        raise AssertionError()
    print(hex(site),hex(p),key)
for sites,key in [((0x2755a86,0x2755e03),'height'),((0x2755aca,0x2755e44),'tx_index'),
                  ((0x2755b18,0x2755e8d),'is_frontend'),((0x2755b51,0x2755ec7),'expires_after')]:
    x,y = [a.ref(ix[i]) for i in sites]
    if not (x==y and a.image[x:x+len(key)]==key.encode()):
        raise AssertionError()
    print(hex(x),key)
if not (ix[0x2755cc9].bytes[-4:]==b'user'):
    raise AssertionError()
if not (ix[0x2755d41].bytes[-4:]+ix[0x2755d3a].bytes[-2:]==b'action'):
    raise AssertionError()
if not (ix[0x2755da6].bytes[-2:]==b'id'):
    raise AssertionError()
if not (ix[0x282dec3].bytes[-8:]+ix[0x282ded1].bytes[-3:]==b'broadcaster'):
    raise AssertionError()
if not (ix[0x2755c11].op_str==ix[0x2755f63].op_str=='r14, 0x125'):
    raise AssertionError()
if not (ix[0x275592f].op_str==ix[0x2755961].op_str=='edx, 6'):
    raise AssertionError()
if not ([ix[k].op_str for k in (0x2755c6f,0x2755c73,0x2755c77)]==['bpl, 1','bpl, 4','bpl, 0x86']):
    raise AssertionError()

# Reject the same-size RE-022 candidate without aligning different instructions.
d = f.root/'RE-022-i3924-delayed-action-vecref-serialize'
r, = a.json.loads((d/'records.json').read_text())['records']
raw = (d/'bodies.bin').read_bytes()
if not (len(raw)==842 and a.sha(raw)==r['source_body_sha256']):
    raise AssertionError()
target = a.image[left-4096:left-4096+842]
mask = {i for rel in r['relocations'] for i in range(rel['offset'],rel['offset']+rel['width'])}
diff = [i for i in range(842) if raw[i]!=target[i] and i not in mask]
if not (diff):
    raise AssertionError()
print('RE-022',a.sha(raw),'raw equal',sum(x==y for x,y in zip(raw,target)),
      'excluded',len(mask),'remaining differences',len(diff),diff)

for va,plan,limit,loop in [
    (0x22997f0,[0x25e7d40,0x25e7940,f.grow,f.reserve,f.free,f.copy,f.free,f.free,f.resume],
     0x2299832,0x2299840),
    (0x22999e0,[0x25e80c0,0x25e7c10,f.copy,f.free,f.free,f.reserve,f.free,f.resume],
     0x2299a19,0x2299a20)]:
    raw,r = f.specimen('thinlto-wave4-census','census.json',va)
    partial,old = f.specimen('thinlto-external-slots-link','linked-comparison.json',va)
    if not (r['source_body_sha256']==old['unlinked_sha256']):
        raise AssertionError()
    if not ('SerializeTuple' in r['symbol']):
        raise AssertionError()
    ops = f.compare(va,raw,r['relocations'],plan)
    remaining = [dest for dest in plan if dest not in (f.free,f.copy,f.resume)]
    f.compare(va,partial,old['relocations'],remaining)
    for dest in remaining:
        a.body(dest)
    if not (ops[limit].op_str=='edx, 0x10'):
        raise AssertionError()
    if not ((ops[limit+3].mnemonic,ops[limit+3].op_str)==('jae',hex(loop+16))):
        raise AssertionError()
    if not ((ops[loop+3].mnemonic,ops[loop+3].op_str)==('je',hex(loop+35))):
        raise AssertionError()
    if not (ops[loop+5].op_str=='byte ptr [r15 + rax], 0'):
        raise AssertionError()
    if not ((ops[loop+14].mnemonic,ops[loop+14].op_str)==('jns',hex(loop))):
        raise AssertionError()
    a.call(ops.values(),loop+28,plan[0])
    a.call(ops.values(),loop+47,plan[1])
    print('tuple',hex(va),'raw',old['before'],'partial',old['after'],'placed',len(raw))
    # Resolve the header choice only, beginning with a present byte buffer.
    if not (ops[loop].op_str=='r12, rax' and ops[loop].mnemonic=='cmp'):
        raise AssertionError()
    if not (ops[loop+10].op_str=='rax, [rax + 1]' and ops[loop+10].mnemonic=='lea'):
        raise AssertionError()
    if not (ops[limit+5].op_str=='eax, eax' and ops[limit+5].mnemonic=='xor'):
        raise AssertionError()
    for data,want in [(b'',1),(bytes([127])*15,1),(bytes(16),0),(bytes(14)+b'\x80',0),(b'\xff',0)]:
        pc = limit
        for step in range(100):
            op = ops[pc]
            pc += op.size
            if op.mnemonic=='cmp':
                if op.address==limit:
                    value = len(data)-op.operands[1].imm
                elif op.address==loop:
                    value = len(data)-index
                else:
                    if not (op.address==loop+5):
                        raise AssertionError()
                    value = int.from_bytes(data[index:index+1],'little',signed=True)
            elif op.mnemonic in ('jae','je','jns'):
                if (value==0 if op.mnemonic=='je' else value>=0):
                    pc = op.operands[0].imm
            elif op.mnemonic=='xor':
                index = 0
            elif op.address==loop+10:
                index += 1
            elif op.mnemonic=='call':
                if not (op.operands[0].imm==plan[want]):
                    raise AssertionError()
                print('header',hex(va),data.hex(),hex(plan[want]))
                break
            else:
                if not (op.mnemonic in ('nop','mov','lea')):
                    raise AssertionError()
        else:
            raise AssertionError('header call not reached')

for site,dest in [(0x21fca77,0x21fce40),(0x21fccc7,0x21fcef0)]:
    if not ((ix[site].mnemonic,ix[site].op_str)==('jne',hex(dest))):
        raise AssertionError()
if not (ix[0x21fcd48].op_str=='rdx, [rsp + 0x50]'):
    raise AssertionError()
if not (ix[0x21fcd5d].op_str=='eax, dword ptr [rsp + 0x70]'):
    raise AssertionError()
if not (ix[0x2755244].op_str=='edx, 0xf'):
    raise AssertionError()
if not ((len(mask),len(diff))==(108,674)):
    raise AssertionError()
