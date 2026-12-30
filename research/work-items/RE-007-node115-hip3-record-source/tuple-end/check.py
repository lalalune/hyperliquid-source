"""Direct tuple branch, linked Rust body and sink error prefixes."""
import hashlib, json, runpy, struct, subprocess, sys
from pathlib import Path

parent = Path(__file__).parents[1]
s = runpy.run_path(str(parent/'metadata-dispatch/check.py'))
image, ends = s['load']()
ins = {}
start = 0x22997f0
for a in (0x2cea800, 0x2255a40, 0x2bc8a50, 0x2296e80, start):
    ins.update(s['body'](image, ends, a, ends[a]))

for a, op in {
    0x2cea823:'call 0x25e8750', 0x2cea82f:'jne 0x2cea841',
    0x2255a81:'movabs rbp, 0x8000000000000000',
    0x2255b7b:'lea r14, [rbp + 4]', 0x2255c5b:'cmp byte ptr [rbx + 0xc], 2',
    0x2255c5f:'jne 0x2255d10', 0x2255c9d:'call 0x25e7940',
    0x2255cae:'jne 0x2255d96', 0x2255cb4:'mov qword ptr [rsp + 0x40], rbp',
    0x2255d1b:'call 0x25e7940', 0x2255d29:'jne 0x2255e66',
    0x2255d2f:'mov qword ptr [rsp + 0x40], rbp',
    0x2255d5c:'call 0x2bc8a50', 0x2255d69:'jne 0x2255daf',
    0x2bc8b83:'call 0x25e7670', 0x2bc8b90:'jne 0x2bc8d28',
    0x2bc8ba5:'call 0x25e8750', 0x2bc8bae:'jne 0x2bc8d47',
    0x2bc8bbd:'call 0x2bc6090', 0x2255d76:'call 0x2296e80',
    0x2296e97:'neg rax', 0x2296e9a:'jno 0x2296ea5',
    0x2296ea0:'jmp 0x2296f4e', 0x2296f51:'call 0x223a820',
    0x2255d80:'jne 0x2255de0', 0x2255d8c:'call 0x22997f0',
    0x2299811:'neg rax', 0x2299814:'jno 0x2299822', 0x2299816:'add rbp, 4',
    0x229981a:'mov qword ptr [rbx], rbp', 0x229981d:'jmp 0x2299966',
    0x2255d91:'jmp 0x2255ba4', 0x2255bac:'jne 0x2255e78',
    0x2255e82:'mov qword ptr [r14 + 8], rcx', 0x2255e8b:'mov qword ptr [r14 + 0x10], rcx',
    0x2255e94:'mov qword ptr [r14], rax',
}.items():
    assert ins[a].mnemonic+' '+ins[a].op_str == op, hex(a)

path = s['items']/'RE-002-node115-thinlto-external-slots-link'
doc = json.loads((path/'linked-comparison.json').read_bytes())
assert doc['target_sha256'] == s['pin']
r, = (x for x in doc['records'] if x['start']==start)
assert r['end']==ends[start]
at = r['source_offset']
dst = image.get(start, ends[start]-start)
src = (path/'linked-code.bin').read_bytes()[at:at+len(dst)]
assert hashlib.sha256(src).hexdigest()==r['source_body_sha256']
print('linked input',src.hex())
placed = bytearray(src)
for rel, target in zip(r['relocations'], (0x25e7d40,0x25e7940,0x231dc90,0x231e050), strict=True):
    off = rel['offset']
    assert rel==dict(offset=off,width=4,kind=4,addend=-4)
    i = ins[start+off-1]
    assert i.mnemonic=='call' and i.size==5 and i.operands[0].imm==target
    struct.pack_into('<i',placed,off,target-start-off-4)
    print('call',hex(i.address),hex(target))
assert placed==dst
for off in r['placed']+[x['offset'] for x in r['relocations']]+[0x2299814-start]:
    bad = placed.copy()
    bad[off] ^= 1
    assert bad!=dst
print('raw linked',sum(x==y for x,y in zip(src,dst)),'placed',len(dst),'mutants',len(r['placed'])+5)
keys = {}
for line in (parent/'sub-deployer-keys/offline.log').read_text(encoding="utf-8").splitlines():
    if line.startswith('tag '):
        _, tag, value = line.split()
        keys[int(tag)] = bytes.fromhex(value)
expected = []
for tree in (False,True):
    for named in (False,True):
        for tag in range(23):
            key = keys[tag]
            parts = [key[:1], key[1:10], key[10:]] if tag<8 else [key]
            items = ([b'\xadsub_deployers'] if named else [])+[b'\x92',b'\x92']+parts+[b'\x92']
            items += [b'\xd9\x2a0x'+bytes(range(i,i+20)).hex().encode() for i in (0,20)]
            items += [b'\x92',keys[9],b'\x90']
            for n in range(len(items)+1):
                expected.append(''.join(b.hex()+' ' for b in items[:n])+('ok' if n==len(items) else 'err'))
result = subprocess.check_output([sys.argv[1]])
assert result.decode().splitlines()==expected
print('success',92,'short circuits',len(expected)-92,'output',hashlib.sha256(result).hexdigest())
