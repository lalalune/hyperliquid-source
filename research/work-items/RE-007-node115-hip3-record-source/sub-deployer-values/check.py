"""Check the two compiled generic bodies and the concrete value path."""
import hashlib, json, runpy, struct, subprocess, sys
from pathlib import Path

s = runpy.run_path(str(Path(__file__).parents[1]/'metadata-dispatch/check.py'))
image, ends = s['load']()
ins = {}
for start in [0x2255a40,0x2296e80,0x223a820,0x2387b20,0x2eabb50,0x25e7940,0x25e8750]:
    ins.update(s['body'](image,ends,start,ends[start]))

def compare(folder,start,targets):
    path = s['items']/folder
    j = json.loads((path/'comparison.json').read_text(encoding="utf-8"))
    assert j['target_sha256']==s['pin']
    r, = (x for x in j['records'] if x['start']==start)
    assert ends[start]==r['end']
    n = r['end']-start
    pos = r['source_offset']
    src = (path/'bodies.bin').read_bytes()[pos:pos+n]
    assert hashlib.sha256(src).hexdigest()==r['source_body_sha256']
    dst = image.get(start,n)
    placed = bytearray(src)
    print(folder,r['symbol'],src.hex())
    for rel,dest,ref in zip(r['relocations'],targets,r['refers'],strict=True):
        off = rel['offset']
        assert rel['width']==4 and rel['addend']==-4
        i, = (i for a,i in ins.items() if a+i.size==start+off+4)
        if rel['kind']==4:
            assert i.mnemonic=='call' and i.imm_size==4 and i.operands[0].imm==dest
        else:
            assert i.mnemonic=={2:'lea',9:'mov' if dest==0x64e4d08 else 'call'}[rel['kind']]
            assert 'rip' in i.op_str and i.disp_size==4 and start+off+4+i.disp==dest
        print(hex(i.address),off,hex(dest),ref)
        placed[off:off+4]=struct.pack('<i',dest-start-off-4)
    assert placed==dst
    for rel in r['relocations']:
        bad=placed.copy()
        bad[rel['offset']] ^= 1
        assert bad!=dst
    print('raw',sum(a==b for a,b in zip(src,dst)),'placed',n,'of',n,'mutants rejected',len(targets))

compare('RE-002-node115-trading-state-encoders',0x2296e80,
        [0x25e7940,0x25e9c70,0x64df4a0,0x223a820])
compare('RE-010-alt-action-serializers',0x223a820,
        [0x25e7940,0x64df480,0x64e4d08,0x2387b20,0x25e8750,0x25e8bf0,
         0x227e2e0,0x64df4a0,0x642c1e0,0x64df520,0x64df498,0x64df4a0,0x63f0a50])
info,target,pos=image.relocs()[0x64e4d08]
assert (info,target)==(8,0x2eabb50)
print('RELA',hex(pos),image.data[pos:pos+24].hex())
for a,op in {
    0x2255c0f:'lea r13, [r15 + 8]',0x2255d73:'mov rdx, r13',0x2255d76:'call 0x2296e80',
    0x223a83c:'mov rcx, qword ptr [rdx]',0x223a83f:'mov rsi, qword ptr [rdx + 8]',
    0x223a851:'mov rdx, qword ptr [rax + 0x10]',0x223a98f:'mov esi, 0x2a',
    0x223a994:'mov ecx, 0x14',0x223a99f:'xor r8d, r8d',0x223a9a2:'call rbx',
    0x2387b90:'mov rcx, qword ptr [rcx + 0xe8]',0x2387c20:'mov rdx, qword ptr [rcx]',
    0x2387c2f:'movzx eax, word ptr [rcx + 0xe4]',0x2387c39:'cmp ax, word ptr [rdx + 0xe6]',
    0x2387c4b:'add r8, 0xf0',0x2387ce1:'lea rax, [rax + rax*4]',
    0x2387ce5:'lea rax, [rdx + rax*4]',0x2387ce9:'add rax, 8',
}.items():
    assert ins[a].mnemonic+' '+ins[a].op_str==op,(hex(a),ins[a].op_str)
assert ins[0x2eabb62].bytes.hex()=='66c7073078'
digits=image.get(0x455d40,16)
print('table',digits.hex())
assert digits==b'0123456789abcdef'

# Generate physical node images from an ordered stream, independently
# of the Rust reader. Include ascending, descending and zero-heavy bytes.
stream = bytearray()
expected = []
def case(header,nodes,wire=None):
    stream.append(len(nodes))
    stream.extend(header)
    stream.extend(b''.join(nodes))
    expected.append('' if wire is None else wire.hex())

def tree(level,fan,leaf,seed):
    nodes,keys=[],[]
    def fill(h,parent,edge):
        node=bytearray(328)
        nodes.append(node)
        ident=len(nodes)
        count=fan if h else leaf
        struct.pack_into('<Q',node,0,parent)
        struct.pack_into('<HH',node,228,edge,count)
        for i in range(count+1):
            if h:
                struct.pack_into('<Q',node,232+8*i,fill(h-1,ident,i))
            if i<count:
                key=(len(keys)*257+seed).to_bytes(4,'big')+bytes((seed+j)%256 for j in range(16))
                keys.append(key)
                node[8+20*i:28+20*i]=key
        return ident
    fill(level,0,0)
    n=len(keys)
    header=struct.pack('<4Q',seed,1,level,n)
    prefix=bytes([144+n]) if n<16 else b'\xdc'+struct.pack('>H',n)
    wire=prefix+b''.join(b'\xd9\x2a0x'+k.hex().encode() for k in keys)
    case(header,nodes,wire)
    return header,nodes

case(struct.pack('<4Q',0,0,99,999),[],b'\x90')
for seed in range(256):
    tree(0,0,seed%12,seed)
for h in (1,2):
    for f in range(1,12):
        for l in (5,6,7,8,11):
            header,nodes=tree(h,f,l,f+l)
good=len(expected)
for index,offset in ((0,232),(0,230),(1,0),(1,228),(1,230),(2,0),(2,228),(2,230)):
    copy=[x.copy() for x in nodes]
    copy[index][offset]^=128
    case(header,copy)
for at in (8,16,24,28):
    bad=bytearray(header)
    bad[at]^=128
    case(bad,nodes)
actual=subprocess.check_output([sys.argv[1]],input=stream).decode().splitlines()
assert actual==expected
print('valid',good,'corrupt',len(expected)-good,'input_sha256',hashlib.sha256(stream).hexdigest(),
      'output_sha256',hashlib.sha256('\n'.join(actual).encode()).hexdigest())
# Omitting separators or using preorder would change all multi-node outputs.
assert actual[257][2:90]!=actual[257][2+5*88:90+5*88]
