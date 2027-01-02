from pathlib import Path
import runpy
import vault_amount_helper115 as v

here = Path(__file__).resolve().parent
t = runpy.run_path(str(here.parent/'split-availability/target.py'))
b, image, base = t['b'], t['image'], t['base']
special = t['special']
lookup, probe = 0x47171f0, 0x3ee6af0
for va in (lookup, probe, v.HASHER, v.SIPWRITE):
    base['window'](*image.exact_fde(va), *image.exact_fde(va))
base['window'](*image.exact_fde(0x44ae810),0x44aec00,0x44aec2f)
addr, rows, ctrl = t['ctx']+0xa8, b.HEAP_BASE+0x1b000, b.HEAP_BASE+0x1d000

class Indexed(t['Source']):
    def __init__(self):
        super().__init__()
        self.index = v.Harness(image)
        sub = self.index.machine
        sub.real |= {probe}
        sub.memory.statics[v.SLOT_BOUNDS] = v.MARK_BASE+v.SLOT_BOUNDS

    def reserve(self,m):
        if not (m.regs[b.RDI]==addr and m.regs[b.RSI]==t['key']):
            raise AssertionError()
        sub = self.index.machine
        sub.memory.heap = m.memory.heap
        self.index.log = []
        try:
            m.regs[b.RAX] = sub.run(lookup,{v.RDI:addr,v.RSI:t['key']})
        except v.Panicked:
            if not (self.index.log == [('bounds',3,3)]):
                raise AssertionError()
            raise b.Panicked('bounds')

    def fresh(self, case):
        super().fresh(case)
        mem = self.machine.memory
        keys, words, seeds, tags, buckets = self.table
        for off, val in zip((8,16,24,32,56,64),(rows,len(keys),ctrl,31,*seeds)):
            mem.write(addr+off,8,val)
        mem.put_bytes(ctrl, bytes(tags+tags[:16]))
        for i, bucket in enumerate(buckets,1):
            mem.write(ctrl-8*i,8,bucket)
        for i,(k,w) in enumerate(zip(keys,words)):
            start = rows+112*i
            mem.put_bytes(start,bytes([0xa5])*112)
            mem.put_bytes(start+88,k)
            mem.write(start+72,8,w)

def fixture(i):
    key = bytearray(special[i%8])
    if i%17:
        key[i%20] ^= 1
    key = bytes(key)
    seeds = [i*731+3, 2**63+i*127]
    h = v.siphash13(*seeds,key)
    pos, tag = h&31,h>>57
    tags, buckets = [255]*32,[3]*32
    other = key[:19]+bytes([key[19]^128])
    mode = i//8%8
    keys = [other,key,bytes(20)]
    for j in range(16):
        tags[(pos+j)&31]=128
    tags[pos],buckets[pos]=tag,0
    hit=(pos+22)&31
    tags[hit],buckets[hit]=tag,1
    if mode==0:
        keys=[]
    if mode in (1,2):
        keys=[key if mode==1 else other]
    if mode==3:
        tags[pos]=255
    if mode==4:
        tags[hit]^=1
    if mode==5:
        buckets[pos]=3
    if mode==6:
        buckets[pos]=1
        tags[hit]=255
    w = [0,1,99,100,101,2**63-1,2**63,b.U64][i%8]
    return key,(keys,[31 if len(keys)>1 else w,w,31][:len(keys)],seeds,tags,buckets)

def capacity(source,i,start):
    key,source.table=fixture(i)
    case=b.Case('source','deque',[],[1],start=start,cap=1,head=0,mode=4,flag=0,capb=1)
    out=source.read(case,key,None)
    if not (out.endswith(' -')):
        raise AssertionError()
    keys,words,seeds,tags,buckets=source.table
    fields=[start,*key,*seeds,*tags,*buckets,len(keys)]
    for k,w in zip(keys,words):
        fields.extend([*k,w])
    return fields,out.split()[0]
