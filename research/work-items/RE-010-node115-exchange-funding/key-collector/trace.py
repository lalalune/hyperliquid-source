"""Follow the first long sorted funding vectors through build and drop."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'auxiliary-set'))
from set import x, trace, slots, img

# Supply the full reset extent requested by auxiliary-set in this process.
x.HEAP_SIZE = max(x.HEAP_SIZE, 0x22000)
assert slots[0x64e4e30] == 0x4f3a3e0


class SortMachine(x.Machine):
    def step(self, row):
        r = self.regs
        if row.va in (0x22c08a7,0x5346ead):
            self.memory.statics[0x64e4e30] = slots[0x64e4e30]
            self.real.update((0x4f3a3e0,0x4f619f0))
        if row.va == 0x4f3a3e0:
            events.append(('sort',r[x.RSI]))
        if row.va == 0x4f619f0:
            assert r[x.RDX] == r[x.RSP]+8 and r[x.R8] == 1
            events.append(('drift',r[x.RSI],r[x.RCX]))
        if row.va in (0x51d1410,0x243c5e0):
            buf, start, cap, end = [self.memory.read(r[x.RSI]+i,8) for i in range(0,32,8)]
            assert start == buf and cap == 32
            events.append(('build',hex(row.va),(end-start)//8))
        return super().step(row)


x.Machine = SortMachine
for va in (0x5346dd0,0x22c06b0,0x4f3a3e0,0x4f619f0,0x51d1410,0x243c5e0):
    print('FDE',*map(hex,img.exact_fde(va)))
for n in range(20,24):
    for split in range(n-12,12):
        for mode in (0,2):
            keys = sorted([125,135,1<<63,2**64-1]+list(range(n-4)))
            date = 2024<<13|17
            count = n-2*(mode==2)
            for second in (False,True):
                events = []
                result = trace(keys,split,mode,0,date,second)
                assert result[:2] == [1,count]
                expected = [('sort',count),('drift',count,512)] if count>=21 else []
                assert events == expected+[('build','0x243c5e0' if second else '0x51d1410',count)],events
                print('path',n,split,mode,events)
                if second:
                    assert result == first
                else:
                    first = result
            print(mode,split,0,date,n,*keys,'|',*first)

# Sorted outputs alone cannot distinguish the two sort paths.
for second, field in [(False,0x5346e92),(True,0x22c0872)]:
    assert img.blob[img.offset(field)] == 21
    args = list(range(21)),10,0,0,date,second
    events = []
    good = trace(*args)
    baseline = events
    events = []
    assert trace(*args,changes={field:22}) == good
    assert baseline[:2] == [('sort',21),('drift',21,512)] and events == baseline[2:]
    print('detected threshold 22 at',hex(field),baseline,events)
