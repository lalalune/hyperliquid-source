"""Replay the panic line builder and nested Display callbacks."""
import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from runpy import run_path

root = Path(__file__).resolve().parent.parent
prior = root/'panic-writer-tables'
with redirect_stdout(StringIO()) as log:
    old = run_path(str(prior/'compare.py'))
require, digest, compare, body, sections, rel, ctx, node, linked, indirect, delta, closure = (
    old[k] for k in 'require digest compare body sections rel ctx node linked indirect delta closure'.split())
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 #115',digest(node),'writers',digest(log.getvalue().encode()))
bindings = old['bindings'].copy()
census = root.parent/'RE-002-node115-rust-tls-runtime-census'
rows = json.loads((census/'census.json').read_bytes())
blob = (census/'bodies.bin').read_bytes()
require(rows['target']['sha256']==digest(node))
print('CENSUS',digest(blob),rows['toolchain']['rustc'])


def literal(i, k, a):
    r, = [r for r in rel[i].iter_relocations() if r['r_offset']==k]
    s = ctx['symbol'](r)
    n, off = s['st_size'], s['st_value']
    if s["st_info"]["type"]=="STT_SECTION":
        n = sections[s["st_shndx"]]["sh_size"]
    raw = sections[s['st_shndx']].data()[off:off+n]
    require(n>0 and len(raw)==n and r['r_addend']==-4)
    compare(node[a:a+n],raw,[0,-1])
    print('LITERAL',i,k,s.name,hex(a),raw.hex())
    return a


def tls(pc, i, destinations, tpoff):
    row, = [r for r in rows['records'] if r['start']==pc]
    require(row['end']==ctx['frames'][pc]['end'] and row['match_tier']=='unique_fde')
    require(sections[i].name.endswith(row['symbol']) and row['crate']=='std')
    t = body(pc)
    k = row['source_offset']
    raw = blob[k:k+len(t)]
    require(digest(raw)==row['source_body_sha256'] and digest(t)==row['target_body_sha256'])
    pred = bytearray(raw)
    print('SOURCE',row['cgu'],row['symbol'],hex(pc),hex(row['end']),raw.hex())
    for r, a in zip(row['relocations'],destinations,strict=True):
        k, kind, add = r['offset'], r['kind'], r['addend']
        require(r['width']==4 and pred[k:k+4]==bytes(4))
        if kind==22:
            require(k==tpoff and raw[k-3:k-1]==b'\x48\x8b' and raw[k-1] & 199==5)
            pred[k-2:k] = bytes([0xc7,0xc0+((raw[k-1]>>3)&7)])
            value = a
        else:
            require(kind in (2,4,9))
            value = a+add-pc-k
        print('PLACE',k,kind,add,hex(a),delta(value).hex())
        pred[k:k+4] = delta(value)
        require(t[k:k+4]!=delta(value+8))
    compare(t,pred,range(len(t)))
    print('TARGET',hex(pc),t.hex(),'raw',sum(x==y for x,y in zip(raw,t)),'placed',len(t))


line = 0x5c80370
for k in (84,119):
    compare(body(closure)[k:k+5],b'\xe8'+delta(line-closure-k-5),[0,1])
    print('CALL',hex(closure+k),body(closure)[k:k+5].hex(),hex(line))
def got(pc):
    a = {0x1688a20:0x64e0270,0x1689420:0x64e0a98,0x167fa70:0x64df720}[pc]
    require(ctx["writers"][a]==pc)
    print("GOT RELATIVE",hex(a),hex(pc))
    return a


for pc in (0x1688a20,0x1689420):
    bindings[linked(pc,'sysroot-shared-bindings')] = (9,got(pc))
# The str Display tail shares Formatter::pad's entry. Do not assume unique identity.
got(0x167fa70)
require(body(0x5ca7380) != sections[1945].data()[:15]+delta(0x64df720-0x5ca7393))
print("NEGATIVE",sections[1945].data().hex(),body(0x5ca7380).hex())
bindings[1945] = (2,0x5ca7380)
bindings[2747] = (2,literal(1943,78,0x44ddb5))
main = 0x64fffe8
bss = ctx['elf'].get_section_by_name('.bss')
require(bss['sh_addr']<=main<=bss['sh_addr']+bss['sh_size']-8)
tid, syscall, memset = [next(iter(ctx['slots'][s])) for s in ('gettid','syscall','memset')]
fmt = literal(449,373,0x434fac)
require(literal(449,494,fmt)==fmt)

def slot(suffix):
    a, = [a for name,(kind,a) in bindings.items()
          if isinstance(name,str) and name.endswith(suffix)]
    return a


drop = bindings[225][1]
cursor = bindings[2826][1]
tls(line,449,[main,-1056,main,literal(449,108,0x45a010),literal(449,146,0x94904a),
              tid,tid,syscall,memset,bindings[1945][1],got(0x1689420),0x5ca7310,
              cursor,fmt,slot('5write'),drop,fmt,drop,drop,ctx['location'](2885),
              slot('slice_index_fail'),bindings[2828][1],bindings[2829][1],slot('panic_fmt'),
              drop,slot('_Unwind_Resume'),slot('panic_in_cleanup')],61)
for other in (2831,2837):
    require(body(line)[352:356]!=delta(bindings[other][1]-line-356))
for a in (0x64c3888,0x64c38d8):
    for off in (56,72):
        print('WRITER',hex(a),off,hex(ctx['writers'][a+off]))
print('PASS Cursor vs Vec/Stderr, all line byte flips and displaced fields rejected')
pc = 0x5ca7310
raw = sections[1943].data()
pred = bytearray(raw)
for r in rel[1943].iter_relocations():
    s = ctx['symbol'](r)
    key = s['st_shndx'] if s['st_shndx']!='SHN_UNDEF' else s.name
    kind, a = bindings[key]
    k = r['r_offset']
    require(kind==r['r_info_type'] and r['r_addend']==-4 and pred[k:k+4]==bytes(4))
    pred[k:k+4] = delta(a-pc-k-4)
    print('LOCATION FIELD',k,kind,key,hex(a))
compare(body(pc),pred,range(len(raw)))
print('LOCATION BODY',hex(pc),raw.hex(),pred.hex(),'raw',sum(x==y for x,y in zip(raw,pred)))
ctx['frame'](pc,1943)
