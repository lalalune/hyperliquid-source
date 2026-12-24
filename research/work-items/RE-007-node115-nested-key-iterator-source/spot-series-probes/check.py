"""RE-007. Continue the spot dispatch differential into both physical maps."""
from pathlib import Path
import collections
import hashlib
import runpy
import subprocess
import sys

prior = runpy.run_path(str(Path(__file__).resolve().parents[1]/'spot-dispatch/check.py'))
Spot, t, g, lookup = (prior[k] for k in ('Spot','t','g','lookup'))
mix, inner, token, series = 0x47172c0, 0x45927a0, 0x3ed2180, 0x3ed2280
helpers = {mix, inner, token, series}
if not __debug__:
    raise SystemExit('requires assertions')


class Multi(Spot):
    def setup_vector(self, m):
        super().setup_vector(m)
        m.real |= helpers
        self.visits = collections.Counter()
        step = m.step
        def observe(row):
            if row.va in helpers | {token+60, series+60, token+127, series+131}:
                self.visits[row.va] += 1
            return step(row)
        m.step = observe
        # Keep the previous queried rows, add distinct unrelated keys.
        mem = m.memory
        for j, (stride, off) in enumerate([(24, 8), (160, 152)]):
            table = self.context + 216 + j*144
            old = mem.read(table+8, 8)
            present = mem.read(table+16, 8)
            n = 28
            entries = self.arena.allocate(n*stride)
            ctrl = self.arena.allocate(32*8+48)+32*8
            self.write_words(table, (n, entries, n, ctrl, 31, 0, n))
            seed = (17+j, 33+self.variant)
            self.write_words(table+56, seed)
            tags = bytearray([255]*32)
            hasher = t.Machine(g.image)
            hasher.real = {inner}
            for i in range(n):
                row = entries + i*stride
                if i==n-1 and present:
                    mem.copy(row, old, stride)
                else:
                    mem.put_bytes(row, b'Z'*stride)
                    mem.write(row+off, 8, 1000+i)
                key = mem.read(row+off, 8)
                h = hasher.run(mix, {t.RDI:seed[0], t.RSI:seed[1], t.RDX:key})
                mem.write(row, 8, h)
                for k in range(32):
                    slot = (h+k)&31
                    if tags[slot]==255:
                        tags[slot] = h>>57
                        mem.write(ctrl-8*(slot+1), 8, i)
                        break
                else:
                    raise AssertionError('fixture full')
            mem.put_bytes(ctrl, bytes(tags+tags[:16]))


if __name__=='__main__':
    print(t.SHA256)
    for a in sorted(helpers | {lookup, *prior['builders']}):
        start, end = g.image.exact_fde(a)
        data = g.raw(a,end-start)
        print(hex(a),hex(end),hashlib.sha256(data).hexdigest())
        if a in helpers or a==lookup:
            print(data.hex())
    lines = subprocess.check_output([sys.argv[1]],text=True).splitlines()
    assert len(lines)==126
    visits = collections.Counter()
    transcripts = []
    for line in lines:
        *args, expected = line.split(' ',5)
        index, wanted, skip, mode, fail = map(int,args)
        if wanted==2 or mode in (7,8) or fail:
            continue
        rig = Multi()
        rig.variant = mode + skip*10 + 20*wanted + 40*(index==3)
        result = rig.execute(index,wanted,skip,mode,fail)
        assert result==expected,(args,result[:230],expected[:230])
        visits.update(rig.visits)
        transcripts.append(line)
        if len(transcripts)<=2:
            print(line[:240])
    print(len(transcripts),hashlib.sha256('\n'.join(transcripts).encode()).hexdigest())
    print({hex(k):v for k,v in sorted(visits.items())})
    assert helpers <= visits.keys()
    for pc in [token+0x83,series+0x87]:
        old = g.raw(pc,1)[0]
        assert old in (8,152)
        bad = Multi({pc:old^8})
        bad.variant = 5
        args = (1,0,0,5,0)
        good = next(x for x in lines if x.startswith('1 0 0 5 0 ')).split(' ',5)[5]
        changed = bad.execute(*args)
        assert changed!=good
        print('rejected',hex(pc),hex(old),good[:145],changed[:145])
