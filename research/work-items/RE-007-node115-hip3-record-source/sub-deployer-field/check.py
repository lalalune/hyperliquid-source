"""Place compiled bodies and compare the integrated field to an ordered oracle."""
import hashlib, json, runpy, struct, subprocess, sys
from pathlib import Path

s=runpy.run_path(str(Path(__file__).parents[1]/'metadata-dispatch/check.py'))
image,ends=s['load']()
ins={}
for a in [0x2bc1520,0x2cea800,0x2d578d0,0x2255a40,0x23896a0]:
    ins.update(s['body'](image,ends,a,ends[a]))
assert ins[0x2bc1765].operands[-1].imm==80
assert ins[0x2bc1772].operands[0].imm==0x2cea800
assert ins[0x2cea83c].operands[0].imm==0x2d578d0
label=image.get(0x2cea818+ins[0x2cea811].disp,ins[0x2cea818].operands[-1].imm)
assert label==b'sub_deployers'
print('label',hex(0x2cea818+ins[0x2cea811].disp),label.hex())
for a,op in {
    0x2255c38:'call 0x23896a0',0x2255c3d:'mov r15, rax',0x2255c40:'mov r13, rdx',
    0x2255d16:'mov edx, 2',0x2255d1b:'call 0x25e7940',0x2255d56:'mov rsi, r15',
    0x2255d5c:'call 0x2bc8a50',0x2255d73:'mov rdx, r13',0x2255d76:'call 0x2296e80',
    0x23896cb:'movzx edx, word ptr [rax + 0x112]',
    0x2389710:'mov rax, qword ptr [rax + 0x120]',
    0x23897af:'movzx ecx, word ptr [rax + 0x110]',0x23897cb:'add rax, 0x128',
    0x2389861:'lea rax, [rdx + rcx]',0x2389865:'add rax, 0x114',
    0x238986b:'lea rcx, [rcx + rcx*2]',0x238986f:'lea rdx, [rdx + rcx*8 + 8]',
}.items():
    assert ins[a].mnemonic+' '+ins[a].op_str==op,(hex(a),ins[a].op_str)
candidate=Path(sys.argv[2]).read_bytes()
print('standalone iterator',len(candidate),'target',ends[0x23896a0]-0x23896a0,
      'sha256',hashlib.sha256(candidate).hexdigest())
assert candidate
loop=s['items']/'RE-010-dex-sub-deployer-loop'
census=json.loads((loop/'census.json').read_text(encoding="utf-8"))
assert census['target_sha256']==s['pin']
wrapper=s['items']/'RE-007-node115-dex-registry-identity-batch-8'
for path,start,name in [(wrapper,0x2d578d0,'records.json'),(loop,0x2255a40,'census.json')]:
    r,=(x for x in json.loads((path/name).read_text(encoding="utf-8"))['records'] if x['start']==start)
    assert r['end']==ends[start]
    n=ends[start]-start
    offset=r['source_offset']
    src=(path/'bodies.bin').read_bytes()[offset:offset+n]
    dst=image.get(start,n)
    for k,b in [('source',src),('target',dst)]:
        assert hashlib.sha256(b).hexdigest()==r[k+'_body_sha256']
    print(path,hex(start),src.hex())
    placed=bytearray(src)
    sites=census['sites'][str(start)]
    assert set(sites)=={str(rel['offset']) for rel in r['relocations']}
    for rel in r['relocations']:
        off=rel['offset']
        assert rel['addend']==-4 and rel.get('width',4)==4
        dest=sites[str(off)]
        end=start+off+4
        i,=(i for a,i in ins.items() if a+i.size==end)
        kind=rel.get('kind',rel.get('type'))
        if kind==4:
            assert i.mnemonic=='call' and i.imm_size==4 and i.operands[0].imm==dest
        else:
            assert i.mnemonic=={9:'call',2:'lea'}[kind]
            assert 'rip' in i.op_str and i.disp_size==4 and end+i.disp==dest
        print(hex(i.address),off,hex(dest),kind)
        placed[off:off+4]=struct.pack('<i',dest-end)
    assert placed==dst
    for off in sites:
        mutation=placed.copy()
        mutation[int(off)]^=1
        assert mutation!=dst
    print('raw',sum(x==y for x,y in zip(src,dst)),'placed',n,'of',n,'mutants rejected',len(sites))

# Use the independently decoded key tables in the sibling target replay.
keys={}
for line in (Path(__file__).parents[1]/'sub-deployer-keys/offline.log').read_text(encoding="utf-8").splitlines():
    if line.startswith('tag '):
        _,tag,value=line.split()
        keys[int(tag)]=bytes.fromhex(value)
assert len(keys)==23
stream=bytearray()
expected=[]
def case(header,ring,nodes,wire):
    assert len(header)==32 and len(ring)==736 and len(nodes)==26
    stream.extend(header+ring+b''.join(nodes))
    for prefix in (b'',bytes([160+len(label)])+label):
        expected.append('' if wire is None else (prefix+wire).hex())

def put(node,at,word):
    struct.pack_into('<Q',node,at,word)

for n in range(24):
    nodes=[bytearray(384) for _ in range(26)]
    rows=[]
    wire=bytes([144+n]) if n<16 else b'\xdc'+struct.pack('>H',n)
    for tag in range(n):
        count=tag%12
        node=nodes[3+tag]
        node[230]=count
        addresses=[bytes([tag,i])+bytes(range(18)) for i in range(count)]
        node[8:8+20*count]=b''.join(addresses)
        rows.append(struct.pack('<4Q',tag,4+tag if count else 0,0,count))
        wire+=b'\x92'+keys[tag]+bytes([144+count])+b''.join(b'\xd9\x2a0x'+a.hex().encode() for a in addresses)
    ring=bytearray(736)
    for head in range(23):
        for i,row in enumerate(rows):
            p=(i+head)%23*32
            ring[p:p+32]=row
        case(struct.pack('<4Q',23,123,head,n),ring,nodes,wire)
    def fill(idx,part):
        node=nodes[idx]
        node[274]=len(part)
        for i,row in enumerate(part):
            node[276+i]=row[0]
            node[8+i*24:32+i*24]=row[8:]
    if n<=11:
        fill(0,rows)
    else:
        mid=n//2
        fill(0,[rows[mid]])
        fill(1,rows[:mid])
        fill(2,rows[mid+1:])
        for index in (1,2):
            put(nodes[0],280+8*index,index+1)
            put(nodes[index],0,1)
            nodes[index][272]=index-1
    header=struct.pack('<4Q',1<<63,1,int(n>11),n)
    case(header,ring,nodes,wire)
good=len(expected)
for idx,at in [(0,276),(0,288),(0,296),(1,272),(2,274),(1,32),(2,0),(0,24),(4,230)]:
    broken=[node.copy() for node in nodes]
    broken[idx][at]^=128
    case(header,ring,broken,None)
actual=subprocess.check_output([sys.argv[1]],input=stream).decode().splitlines()
assert actual==expected, next(i for i,(a,b) in enumerate(zip(actual,expected)) if a!=b)
print('valid',good,'corrupt',len(actual)-good,'input_sha256',hashlib.sha256(stream).hexdigest(),
      'output_sha256',hashlib.sha256('\n'.join(actual).encode()).hexdigest())
