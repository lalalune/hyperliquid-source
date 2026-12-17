"""Perpetual dispatch, including the removed payload's own market."""
from pathlib import Path
import collections
import hashlib
import runpy
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
prev = runpy.run_path(str(root/'event-growth/check.py'))
status = runpy.run_path(str(root/'perp-status/check.py'))
Growth,Null,t,g,d = (prev[k] for k in ('Growth','Null','t','g','d'))
builders = status['starts']


class Perp(Growth):
    def setup_vector(self,m):
        super().setup_vector(m)
        mem = m.memory
        self.sizes_seen = []
        mode = self.mode
        for i,name in enumerate((b'AAA',b'B',b'XYZ',b'END')):
            book = self.markets+i*0x510
            assets = self.arena.allocate(72)
            self.write_words(book,(2,assets,0 if mode==3 and not i else 2))
            mem.write(book+80,8,99 if mode==2 and i==1 else i)
            mem.put_bytes(assets+64,name)
            self.write_words(assets,(len(name),assets+64,len(name)))
            self.write_words(assets+32,(0,1,0))
            mem.write(assets+29,1,7 if mode==1 and i==3 else i)
            mem.write(assets+61,1,6)
        for slot in (g.malloc,g.copy):
            assert mem.statics[slot] in m.slots
        for slot,label in [(0x64df830,'Asset'),(0x64df848,'Decimals')]:
            def fail(m,label=label):
                raise status['Stop'](label)
            mem.statics[slot] = status['rel'][slot]
            m.slots[mem.statics[slot]] = fail
        mem.statics[0x64e1890] = status['rel'][0x64e1890]
        m.real |= {*builders,status['rounding']}
        step = m.step
        def watch(row):
            if row.va in builders:
                self.calls.append(row.va)
            return step(row)
        m.step = watch

    def alloc(self,m):
        n = m.regs[t.RDI]
        if n in (1,3):
            m.regs[t.RAX] = self.arena.allocate(n)
        else:
            super().alloc(m)

    def copy(self,m):
        if m.regs[t.RDX] in (1,3):
            self.move_bytes(m)
        else:
            super().copy(m)

    def project(self,result):
        mem = self.machine.memory
        n = mem.read(self.events+16,8)
        assert len(self.calls)==n+(result in ('Asset','Decimals','null'))
        out = result+''.join(' '+x.split('.')[-1] for x in self.sizes_seen)
        for i in range(n):
            p = mem.read(self.events+8,8)+696*i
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
    print(t.SHA256)
    for a in [*builders,d.visits[0],d.visits[2],0x5a164d0,0x5a17150,prev['helpers'][0]]:
        start,end = g.image.exact_fde(a)
        data = g.raw(start,end-start)
        print(hex(a),hex(end),hashlib.sha256(data).hexdigest())
        if a in d.visits:
            print(data.hex())
    lines = subprocess.check_output([sys.argv[1]],text=True).splitlines()
    assert len(lines)==166
    counts = collections.Counter()
    prefixes = collections.Counter()
    seen = set()
    for line in lines:
        *args,expected = line.split(' ',5)
        rig = Perp()
        result = rig.execute(*map(int,args))
        assert result==expected,(args,result[:320],expected[:320])
        seen.update(rig.machine.seen)
        key = result.split()[0]
        if not counts[key]:
            print(' '.join(args),result[:220])
        counts[key]+=1
        prefixes[key,result.count(" |4 ")] += 1
    print("appended before stop or return", sorted(prefixes.items()))
    print(counts,hashlib.sha256('\n'.join(lines).encode()).hexdigest())
    assert {*builders,0x5a17f97,0x5a17fb1,0x5a18357,0x5a18371} <= seen
    for pc,index in [(0x5182bd1,0),(0x5181e17,2)]:
        args = (index,10000,0,0,0)
        old = g.raw(pc,1)[0]
        assert old==80
        print("descriptor load",hex(pc-3),g.raw(pc-3,4).hex())
        good = Perp().execute(*args)
        bad = Perp({pc:88}).execute(*args)
        assert good.startswith('ok') and bad.startswith('Asset')
        print('rejected',hex(pc),good[:30],bad[:30])
