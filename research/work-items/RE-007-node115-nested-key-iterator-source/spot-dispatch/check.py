"""Static dispatch through both spot builders and their series lookup."""
from pathlib import Path
import hashlib
import runpy
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
prev = runpy.run_path(str(root/'event-growth/check.py'))
status = runpy.run_path(str(root/'spot-status/check.py'))
Growth,Null,t,g,d = (prev[k] for k in ('Growth','Null','t','g','d'))
lookup = 0x3c087b0
builders = status['starts']


class Spot(Growth):
    def setup_vector(self,m):
        super().setup_vector(m)
        mem = m.memory
        self.sizes_seen = []
        malloc = mem.statics[g.malloc]
        status['setup'](m)
        mem.statics[g.malloc] = malloc
        mem.statics[0x64e5a60] = g.image.relative()[0x64e5a60]
        assert mem.statics[0x64e5a60]==lookup
        m.real |= {*builders,lookup}
        book = self.context+144
        pairs = self.arena.allocate(64)
        tokens = self.arena.allocate(688)
        mode = self.mode
        self.write_words(book,(2,pairs,2,2,tokens,1 if mode==7 else 2))
        for off in (0,32):
            self.write_words(pairs+off,(0,1))
        mem.write(tokens+72,1,3)
        mem.write(tokens+344+73,1,2 if mode==8 else 8)
        a,b = self.arena.allocate(24),self.arena.allocate(160)
        self.write_words(book+72,(1,a,int(mode!=0)))
        self.write_words(book+216,(1,b,int(mode!=2)))
        series = 2**64-1 if mode==6 else 25
        self.write_words(a+8,(int(mode==1),series))
        mem.put_bytes(b,b"Z"*160)
        mem.write(b+152,8,series+int(mode==3))
        first,second = {4:(1,2),5:(1,0),6:(0,0),9:(0,0)}.get(mode,(0,1))
        mem.write(b+24,8,first)
        mem.write(b+56,8,second)
        step = m.step
        def watch(row):
            if row.va in builders:
                self.calls.append(m.regs[t.RDI])
            if row.va in (0x5182591,0x5182aaa):
                # Move the formatter fixture's temporary into distinct storage.
                hdr = self.calls[-1]+16
                assert m.regs[t.RAX]==hdr-16
                n = mem.read(hdr+16,8)
                ptr = self.arena.allocate(n)
                mem.copy(ptr,mem.read(hdr+8,8),n)
                mem.write(hdr+8,8,ptr)
            return step(row)
        m.step = watch

    def alloc(self,m):
        if m.regs[t.RDI]==9:
            m.regs[t.RAX] = status['string']
        else:
            super().alloc(m)

    def project(self,result):
        mem = self.machine.memory
        n = mem.read(self.events+16,8)
        assert len(self.calls)==n+(result!='ok')
        out = result+''.join(' '+x.split('.')[-1] for x in self.sizes_seen)
        for i in range(n):
            p = mem.read(self.events+8,8)+712*i
            out += ' |'+' '.join(str(mem.read(p+k,8)) for k in (0,128,152))
            out += ' '+mem.bytes_at(p+160,12).hex()+' '+mem.bytes_at(p+172,20).hex()
            out += ' '+status['project'](mem,p+8)
        if result!='ok':
            children = {mem.read(p+32,8) for off in (24,56) for p in self.rows(self.base+off,56)}
            self.held = {k:v for k,v in self.held.items() if k in children}
        out += self.snapshot()
        heap = mem.read(self.base+8,8)
        for i in range(mem.read(self.base+16,8)):
            out += ' '+mem.bytes_at(heap+40*i,40).hex()
        return out

    def execute(self,index,wanted,skip,mode,fail):
        self.initial = self.prefix = 0
        self.mode,self.fail_at = mode,fail
        try:
            return self.case(index,wanted,skip,3)
        except status['Stop'] as e:
            return self.project(str(e))
        except Null:
            return self.project('null')


if __name__=='__main__':
    import collections
    print(t.SHA256)
    for a in [lookup,*builders,d.visits[1],d.visits[3]]:
        start,end = g.image.exact_fde(a)
        data = g.raw(start,end-start)
        print(hex(a),hex(end),hashlib.sha256(data).hexdigest())
        if a==lookup:
            print(data.hex())
    lines = subprocess.check_output([sys.argv[1]],text=True).splitlines()
    assert len(lines)==126
    counts = collections.Counter()
    seen = set()
    for line in lines:
        *args,expected = line.split(' ',5)
        rig = Spot()
        result = rig.execute(*map(int,args))
        assert result==expected,(args,result[:320],expected[:320])
        seen.update(rig.machine.seen)
        key = result.split()[0]
        if not counts[key]:
            print(' '.join(args),result[:220])
        counts[key]+=1
    print(counts,hashlib.sha256('\n'.join(lines).encode()).hexdigest())
    assert {*builders,lookup,0x3c08851,0x3c088aa,0x3c088d1,0x3c088b7,0x3c08855}<=seen
    for pc,mode in [(0x3c0884e,9),(0x3c088af,5),(0x3c08845,9)]:
        old = g.raw(pc,1)[0]
        args = (1,1,0,mode,0)
        good = Spot().execute(*args)
        bad = Spot({pc:old^8}).execute(*args)
        assert bad!=good
        print('rejected',hex(pc),hex(old),good[110:128],bad[110:128])
    import json
    binary = Path(sys.argv[1]).read_bytes()
    text = next(x.split() for x in subprocess.check_output(['objdump','-h',sys.argv[1]],text=True).splitlines() if ' .text ' in x)
    symbols = subprocess.check_output(['nm','-SC',sys.argv[1]],text=True)
    addr,length,_,label = next(x.split() for x in symbols.splitlines() if x.endswith('::spot::Series::lookup'))
    offset = int(addr,16)-int(text[3],16)+int(text[5],16)
    code = binary[offset:offset+int(length,16)]
    size = g.image.exact_fde(lookup)[1]-lookup
    assert len(code)==int(length,16)!=size
    print(json.dumps(dict(label=label,source_va=addr,file_offset=offset,size=len(code),
        sha256=hashlib.sha256(code).hexdigest(),compiler_hex=code.hex(),dependency=False,
        target=t.SHA256,source_sha256=hashlib.sha256(Path('src/node115-oracle-nested-keys/src/spot.rs').read_bytes()).hexdigest(),
        target_va=hex(lookup),target_size=size,target_sha256=hashlib.sha256(g.raw(lookup,size)).hexdigest(),
        result='extent-mismatch')))
