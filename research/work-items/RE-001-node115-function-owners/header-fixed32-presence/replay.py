"""Static #115 header count, successful field paths and FixedBytes bindings."""
import collections
import itertools
import runpy
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

here = Path(__file__).resolve().parent
sys.argv.append(str(here))
a = SimpleNamespace(**runpy.run_path(str(here.parent/'direct-amount/replay.py')))
header, required, optional = 0x22daf00, 0x233b840, 0x233b3d0
string, fixed = 0x25e8750, 0x298c640
plan = [0x25e7670,0x25e7940,0x5eaa54,string,fixed,0x5eaa5e,string,fixed,
        0x5eaa68,string,0x298ac30,0x5eaa6d,string,fixed,0x4557a0,string,fixed,
        0x5eaa76,required,0x233b900,0x5eaa8b,0x233b370,0x233a480,0x233a010,
        0x233a7b0,0x233ad20,0x5eaaab,0x233a820,0x5eaab4,required,0x233af90,
        0x233a610,0x5eaac8,optional,0x233a5b0,0x233acc0,0x5eaaef,optional,
        0x5eab04,optional,0x5eab10,optional,0x2339fb0]
ix = {}
for v,folder,meta,bindings in [
        (header,'RE-002-node115-deps-wave-alloy-serde','census',plan),
        (required,'RE-011-i3918-evm-header-fields-233a5b0','records',[string,fixed]),
        (optional,'RE-002-i11389-p18-alloy-hex14','census',[string,fixed,0x231dc90,0x231e050])]:
    src = here.parents[1]/folder
    doc = (src/(meta+'.json')).read_bytes()
    blob = (src/'bodies.bin').read_bytes()
    records = a.json.loads(doc)['records']
    r, = [x for x in records if x['start']==v]
    off = r.get('source_offset',sum(x['end']-x['start'] for x in records[:records.index(r)]))
    n = r['end']-v
    raw = blob[off:off+n]
    if not (a.sha(raw)==r['source_body_sha256']):
        raise AssertionError()
    print(folder,a.sha(doc),a.sha(blob),off,a.sha(raw),raw.hex())
    ins = a.body(v,n)
    a.trace(ins)
    ix.update({i.address:i for i in ins})
    target = a.image[v-4096:v-4096+n]
    out = bytearray(raw)
    for rel,dest in zip(r['relocations'],bindings,strict=True):
        k = rel['offset']
        kind = 2 if dest<0x1000000 else 4
        if not ((rel['kind'],rel['width'],rel['addend'])==(kind,4,-4)):
            raise AssertionError()
        if not (raw[k:k+4]==bytes(4)):
            raise AssertionError()
        i, = [i for i in ins if i.address+i.size==v+k+4]
        if kind==2:
            if not (a.ref(i)==dest and i.address+i.disp_offset==v+k):
                raise AssertionError()
        else:
            if not (i.mnemonic in ('call','jmp') and i.address+i.imm_offset==v+k):
                raise AssertionError()
            if not (dest in a.frames):
                raise AssertionError()
        struct.pack_into('<i',out,k,dest-v-k-4)
        print('bind',hex(i.address),kind,hex(dest))
    if not (out==target):
        raise AssertionError()
    for j in range(n):
        bad = out.copy()
        bad[j] ^= 1
        if not (bad!=target):
            raise AssertionError()
    for rel,dest in zip(r['relocations'],bindings,strict=True):
        bad = out.copy()
        k = rel['offset']
        struct.pack_into('<i',bad,k,dest+1-v-k-4)
        if not (bad!=target):
            raise AssertionError()
    print('result',hex(v),sum(x==y for x,y in zip(raw,target)),n,n+len(bindings))

for v in (fixed,string,plan[0],plan[1]):
    a.body(v)
for v,key in zip([x for x in plan if x<0x1000000],
                 'parentHash sha3Uncles miner stateRoot transactionsRoot receiptsRoot difficulty extraData mixHash withdrawalsRoot parentBeaconBlockRoot requestsHash blockAccessListHash'.split(),strict=True):
    if not (a.image[v:v+len(key)]==key.encode()):
        raise AssertionError()
    op, = [i for i in ix.values() if i.mnemonic=='lea' and 'rip' in i.op_str and a.ref(i)==v]
    size = ix[op.address+op.size]
    if size.op_str=='rdi, rsp':
        size = ix[size.address+size.size]
    if not (size.operands[1].imm==len(key)):
        raise AssertionError()
    print(hex(v),key,len(key))
if not (ix[0x233b404].op_str=='r15' and ix[0x233b404].mnemonic=='inc'):
    raise AssertionError()
if not (ix[0x233b40a].op_str=='rsi, r15' and ix[0x233b86b].op_str=='rsi, rbx'):
    raise AssertionError()
# For valid tags, evaluate the length arithmetic separately from the eight skips.
def ops(pc,end):
    while pc<end:
        i = ix[pc]
        yield i
        pc += i.size
    if not (pc==end):
        raise AssertionError()

def count(tags):
    regs = {}
    for i in ops(0x22daf1e,0x22daf56):
        lhs,rhs = i.op_str.split(', ')
        if i.mnemonic in ('mov','movzx'):
            regs[lhs] = tags[i.disp]
        elif i.mnemonic=='cmp':
            if not (i.op_str=='qword ptr [rsi], 1'):
                raise AssertionError()
            carry = tags[i.disp]<1
        elif i.mnemonic=='sbb':
            regs[lhs] -= carry+i.operands[1].imm
        elif i.mnemonic=='lea' and 'rip' not in i.op_str:
            if not (rhs=='[rax + rcx]'):
                raise AssertionError()
            regs[lhs] = regs['eax']+regs['ecx']
        else:
            if not (i.mnemonic=='add'):
                raise AssertionError()
            regs[lhs] += (tags[i.disp] if '[' in rhs else regs[rhs] if rhs in regs else i.operands[1].imm)
    return regs['edx'] & 0xffffffff

fields = [i for i in ops(0x22dafa0,0x22db355) if i.mnemonic=='call' and i.operands[0].imm!=string]
if not (len(fields)==23):
    raise AssertionError()
guards = []
checks = {}
base = 0
for i in ops(0x22db227,0x22db355):
    if i.mnemonic=='lea' and 'rip' not in i.op_str:
        if not ('[r14 +' in i.op_str):
            raise AssertionError()
        base = i.disp
    elif i.mnemonic=='add':
        if not (i.op_str=='r14, 0x30'):
            raise AssertionError()
        base = i.operands[1].imm
    elif i.mnemonic=='cmp' and '[rsp]' not in i.op_str:
        branch = ix[i.address+i.size]
        end = branch.operands[0].imm
        field, = [x for x in fields if i.address<x.address<end]
        if not ((branch.mnemonic,i.operands[1].imm) in [('jne',1),('je',0)]):
            raise AssertionError()
        if not ((field.operands[0].imm==optional)==(branch.mnemonic=='jne')):
            raise AssertionError()
        checks[field.address] = i.address
        guards.append((base,field.address,field.operands[0].imm))
        print('guard',hex(base),hex(field.address),hex(end))
if not ([g[0] for g in guards]==[0,0x27c,16,32,0x29d,0x2be,0x2df,48]):
    raise AssertionError()
hist = collections.Counter()
for bits in itertools.product((0,1),repeat=8):
    tags = dict(zip([g[0] for g in guards],bits))
    omitted = {pc for off,pc,_ in guards if not tags[off]}
    calls = [i.operands[0].imm for i in fields if i.address not in omitted]
    length = count(tags)
    if not (length==len(calls)==15+sum(bits)):
        raise AssertionError()
    if not (calls.count(fixed)==4 and calls.count(required)==2):
        raise AssertionError()
    if not (calls.count(optional)==sum(bits[j] for j in (1,4,5,6))):
        raise AssertionError()
    for _,site,_ in guards:
        mutated = omitted ^ {site}
        if not (sum(i.address not in mutated for i in fields)!=length):
            raise AssertionError()
    hist[length,calls.count(optional)+6] += 1
print('length,fixed-writes -> cases',sorted(hist.items()))
# Every valid combination was checked.
if not (sum(hist.values())==256):
    raise AssertionError()
# Check the four Some edges consume the very pointer tested by the parent.
for off,site,dest in guards:
    if dest==optional:
        seq = list(ops(checks[site],site))
        if not (seq[0].op_str=='byte ptr [r8], 1'):
            raise AssertionError()
        if not (all('r8' not in i.op_str for i in seq[1:])):
            raise AssertionError()
if not (ix[0x233b3db].op_str=='r15, r8' and ix[0x233b3fe].op_str=='byte ptr [r15], 1'):
    raise AssertionError()
if not (ix[0x233b402].mnemonic=='jne' and ix[0x233b402].op_str=='0x233b420'):
    raise AssertionError()
print('valid tag vectors 256, independent guard inversions rejected 2048')
