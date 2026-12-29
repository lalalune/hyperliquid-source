"""Follow the Pattern slice failure into the string and range formatters."""
import json
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import pack

prior = Path(__file__).resolve().parent.parent/'searcher-failures'
with redirect_stdout(StringIO()) as log:
    env = run_path(str(prior/'compare.py'))
require, node, code, slot, place, sec, rodata, ro, check = (
    env[k] for k in 'require node code slot place sec rodata ro check'.split())
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 Linux x86-64 #115',sha256(node).hexdigest(),
      'searcher',sha256(log.getvalue().encode()).hexdigest())

bindings = env['bindings'].copy()
for i,a in [(278,0x16806c0),(282,0x16806d0),(294,0x1680c10),
            (936,0x1689b70),(249,0x167fa70),(215,0x167e9d0)]:
    require(len(code(a))==len(sec[i].data()))
    bindings[9,i] = slot(a)
caller = 0x5cac060
require(code(caller)[1968:1974]==b'\xff\x15'+pack('<i',bindings[9,278]-caller-1974))
print('CALL',hex(caller+1968),code(caller)[1968:1974].hex())


def literal(i,a):
    raw = sec[i].data()
    k = a-ro['sh_addr']
    require(0<=k<=len(rodata)-len(raw))
    print('LITERAL',i,hex(a),'occurrences',rodata.count(raw))
    check('DATA',raw,raw,rodata[k:k+len(raw)])
    bindings[2,i] = a


literal(1187,0x46e98d)
literal(1411,0x478ed3)
literal(1208,0x46ea12)
literal(1459,0x4790cd)
require(sec[1208].data()==''.join(f'{n:02}' for n in range(100)).encode())
for offset,a in [(464,0x455d40),(496,0x450b60)]:
    raw = sec[107].data()[offset:offset+16]
    print('DIGITS',offset,hex(a),rodata.count(raw))
    check('DATA',raw,raw,node[a:a+16])
    require(raw in (b'0123456789abcdef',b'0123456789ABCDEF'))

# Both digit arrays share one input section but are placed separately.
bindings.update({(2,593):0x1687590,(2,849):0x16891d0,
                 (4,87):0x167d1f0,(4,829):0x1688ef0})
for i,a in [(278,0x16806c0),(282,0x16806d0),(593,0x1687590),
            (936,0x1689b70)]:
    place(i,a,bindings)

pc = 0x1688ef0
raw = sec[829].data()
pred = bytearray(raw)
for r in env['rels'][829].iter_relocations():
    s = env['symbol'](r)
    j,k,t = s['st_shndx'],r['r_offset'],r['r_info_type']
    require(r['r_addend']==-4 and pred[k:k+4]==bytes(4))
    if j==107:
        require(t==2 and s['st_size']==16)
        a = {464:0x455d40,496:0x450b60}[s['st_value']]
    else:
        require(s['st_value']==0)
        a = bindings[t,j]
    print('FIELD',k,t,j,s['st_value'],hex(a))
    pred[k:k+4] = pack('<i',a-pc-k-4)
print('BODY',829,sec[829].name,hex(pc),hex(pc+len(raw)))
check('TEXT',raw,pred,code(pc))
env['frame'](829,pc)
d = prior.parent.parent/'RE-002-node115-thinlto-std-vendor-census'
r = json.loads((d/'census.json').read_bytes())['records'][131]
pc = 0x16891d0
require(r['start']==pc and r['end']==pc+74 and sec[849].name.endswith(r['symbol']))
raw = (d/'bodies.bin').read_bytes()[r['source_offset']:][:74]
require(sha256(raw).hexdigest()==r['source_body_sha256'])
print('THIN',hex(pc),r['symbol'],r['cgu'],r['source_body_sha256'])
pred = bytearray(raw)
for f,(k,t,a) in zip(r['relocations'],[(17,4,0x1688ef0),(35,2,0x478ed3),(70,4,0x1688ef0)],strict=True):
    require((f['offset'],f['kind'],f['width'],f['addend'])==(k,t,4,-4))
    require(pred[k:k+4]==bytes(4))
    pred[k:k+4] = pack('<i',a-pc-k-4)
    print('FIELD',k,t,hex(a))
check('TEXT',raw,pred,code(pc))
# Recompute DW_CFA_advance_loc for both epilogues from the compiled code.
ref, = [x for x in env['refs'] if env['symbol'](x)['st_shndx']==849]
pos = ref['r_offset']-8
source = env['record'](env['eh'],pos)
f = env['fde'][pc]
a,b = f['fde'],f['cie']
require(ref['r_info_type']==2 and ref['r_addend']==env['symbol'](ref)['st_value']==0)
require(not f['lsda'] and source[8:17]==pack('<IIB',0,len(raw),0))
cie = env['record'](env['eh'],pos+4-int.from_bytes(source[4:8],'little'))
require(cie==env['record'](node,b))
actual = env['record'](node,a)
linked = bytearray(source)
linked[4:12] = pack('<Ii',a+4-b,pc-a-8)
print('PLAIN FRAME',hex(pos),hex(a),hex(b),linked.hex())
require(linked!=actual)
require(source[17:30]==bytes.fromhex('410e108602430d064383048e03'))
require(source[31:38]==bytes.fromhex('0c0708410c0610') and source[39:]==bytes.fromhex('0c07080000'))


def advances(body):
    first = body.index(b'\x5d\xc3')+1
    last = len(body)-5
    require(body[last-1:last+1]==b'\x5d\xe9' and 7<first<last<first+64)
    print('CFA offsets',7,first,first+1,last)
    return bytes([0x40+first-7,0x40+last-first-1])


require(source[30:39:8]==advances(sec[849].data()))
linked[30:39:8] = advances(raw)
check('DERIVED FDE',source,linked,actual)
for i,a in [(849,pc),(831,0x1688ef0)]:
    original = sec[i].data()
    fields = {k for f in env['rels'][i].iter_relocations()
              for k in range(f['r_offset'],f['r_offset']+4)}
    diff = [k for k,b in enumerate(original) if k not in fields and b!=code(a)[k]]
    require(len(original)==len(code(a)) and diff)
    print('PLAIN',i,len(diff),diff[:8],original.hex())
for k in (17,70):
    other = pack('<i',0x5ca9340-0x16891d0-k-4)
    actual = code(0x16891d0)[k:k+4]
    require(other!=actual)
    print('WRONG PEER',k,other.hex(),actual.hex())
print('PASS code, data and frame byte mutations rejected')

# Decimal display uses the same pairs table as Debug, via the selected GOT slot.
place(905,0x1689420,bindings)
require(raw[16]==0xe8 and raw[69]==0xe9 and raw[44:47]==bytes.fromhex('ff5018'))
print('PASS range call, indirect separator write and tail jump')
