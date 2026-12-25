"""Generate offline expected dates from the two node #115 Gregorian tables."""
from pathlib import Path
from hashlib import sha256
from bisect import bisect_right

a = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(a).hexdigest()=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
for va,size,digest in [
    (0x44acdc0,620,"0b297b78a74a2a59791ffa5eb79e2df09f1adc5eac265146fa10b3edc011a0fc"),
    (0x16290d0,556,"ca0c4f9ba83eb79ccf579c5ea99f4ccf66611d02eff500cd4ea84ef0697db72b"),
]:
    assert sha256(a[va-4096:va-4096+size]).hexdigest()==digest

leaps = a[0x46bcaa:0x46be3b]
flags = a[0x46be3b:0x46be3b+400]
starts = [365*y+b for y,b in enumerate(leaps)]
assert starts[-1]==146097
for y in range(400):
    assert starts[y+1]-starts[y]==366-(flags[y]>>3)

for year in [*range(-400,400),262141,262142]:
    cycle,y = divmod(year,400)
    for ordinal in [1,starts[y+1]-starts[y]]:
        source = (year<<13)|(ordinal<<4)|flags[y]
        for days in (0,1,365,366,1461,36524,106751):
            c,d=divmod(starts[y]+ordinal-1+days,146097)
            slot=bisect_right(starts,d)-1
            dest=(cycle+c)*400+slot
            if dest>262142:
                expected = [int.from_bytes(a[i:i+4],"little") for i in range(0x4679d0,0x4679dc,4)]
            else:
                expected = [(dest<<13)|((d-starts[slot]+1)<<4)|flags[slot],0,0]
            print(source,days,*expected)
