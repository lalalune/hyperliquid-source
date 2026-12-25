"""Offline #3920. Bind two compound ends to their headers and caller state."""
import hashlib, json, runpy, struct
from pathlib import Path

s = runpy.run_path(str(Path(__file__).parents[1]/'metadata-dispatch/check.py'))
image, ends = s['load']()
ins = {}
array, binary, reserve = 0x25e7c10, 0x25e80c0, 0x231e050
copy, free, resume = 0x64df508, 0x64df4a0, 0x63f0a50
seq, pair = 0x227e1b0, 0x22999e0
for a in (0x22927f0,0x2299050,0x2228ba0,seq,pair,array,binary):
    ins.update(s['body'](image,ends,a,ends[a]))

def records(name):
    path = s['items']/('RE-002-node115-'+name+'-link')
    doc = json.loads((path/'linked-comparison.json').read_bytes())
    assert doc['target_sha256']==s['pin']
    return doc['records'], (path/'linked-code.bin').read_bytes()

def operand(a,off,d):
    end = a+off+4
    i, = [ins[x] for x in range(end-6,end) if x in ins and x+ins[x].size==end]
    assert i.mnemonic in ('call','jmp')
    if d in (copy,free):
        assert i.disp_size==4 and 'rip' in i.op_str and end+i.disp==d
    else:
        assert i.imm_size==4 and i.operands[0].imm==d
    print('operand',hex(i.address),off,hex(d))

def check(a,src,sha,links):
    dst = image.get(a,ends[a]-a)
    assert len(src)==len(dst) and hashlib.sha256(src).hexdigest()==sha
    print('linked',hex(a),src.hex())
    placed = bytearray(src)
    for off,d,already in links:
        operand(a,off,d)
        delta = d-a-off-4
        assert struct.unpack_from('<i',src,off)[0]==(delta if already else 0)
        if not already:
            struct.pack_into('<i',placed,off,delta)
    assert placed==dst
    for off in [0]+[o for o,_,_ in links]:
        bad = placed.copy()
        bad[off] ^= 1
        assert bad!=dst
    print('prelinked equal',sum(x==y for x,y in zip(src,dst)),'placed',len(dst),'mutants',1+len(links))

rows,data = records('thinlto-external-slots')
for a,direct in [(pair,[binary,array,reserve]),(seq,[array,reserve])]:
    r, = (r for r in rows if r['start']==a)
    assert r['end']==ends[a]
    links = list(zip(r['placed'],[copy,free,free,free,resume],[True]*5,strict=True))
    for rel,d in zip(r['relocations'],direct,strict=True):
        off = rel['offset']
        assert rel==dict(offset=off,width=4,addend=-4,kind=4)
        links.append((off,d,False))
    pos = r['source_offset']
    check(a,data[pos:pos+ends[a]-a],r['source_body_sha256'],links)

rows,data = records('rmp-encode')
for a in (binary,array):
    r, = (r for r in rows if r['id'].endswith(f'-{a:x}'))
    print('header',r['symbol'])
    pos = r['offset']
    assert r['length']==ends[a]-a
    links = []
    for f in r['fields']:
        assert f['kind']==4 and f['addend']==-4
        assert f['destination'] in (reserve,0x25eab50)
        links.append((f['offset'],f['destination'],True))
    check(a,data[pos:pos+r['length']],r['sha256'],links)

for a,op in {
    0x2292806:'movabs r14, 0x8000000000000000',
    0x2292862:'mov qword ptr [rsp + 0x18], r14',
    0x229288c:'mov qword ptr [rsp + 0x18], r14',
    0x22928c8:'lea rsi, [rsp + 0x18]',0x22928d0:'call 0x2299050',
    0x2299067:'neg rax',0x229906a:'jno 0x2299075',0x2299070:'jmp 0x229911e',
    0x229912f:'jmp 0x2228ba0',0x2228dbb:'call 0x227e1b0',
    0x22928d9:'jne 0x2292934',0x22928db:'lea rsi, [rsp + 0x18]',
    0x22928e3:'call 0x22999e0',0x2299a04:'jo 0x2299aa2',
    0x2299a19:'cmp edx, 0x10',0x2299a1c:'jae 0x2299a30',
    0x2299a23:'je 0x2299a43',0x2299a2e:'jns 0x2299a20',
    0x2299a5d:'jne 0x2299abb',0x227e1d4:'jo 0x227e24b',
}.items():
    assert ins[a].mnemonic+' '+ins[a].op_str==op,hex(a)
print('pair sentinel and nested sequence control flow pass')
