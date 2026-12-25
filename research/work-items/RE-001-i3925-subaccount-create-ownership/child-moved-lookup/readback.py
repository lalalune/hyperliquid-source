"""MIT. Consume the actual descriptor after both buffers move."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'child-dual-growth'))
from paired import x, im, SHA, trial, cap, check, rows, base, new, child, words, arg, key, get

print(SHA,sys.version.split()[0])
check(im.exact_fde(get)==(get,0x26fe80c),'lookup FDE')
hits = misses = stale = 0
for n in (4,8,16,32,64):
    for mixed in (False,True):
        for retry in (0,1):
            cpu = x.Machine(im)
            trial(cpu,n,mixed,retry,False)
            m = cpu.memory
            k = cap(n)
            moved = m.read(base+8,8)
            count = m.read(base+16,8)
            check(moved!=rows and count==k+1,'move')
            check(m.bytes_at(rows,96*k)==b'\xde'*(96*k),'old rows')
            check(m.read(base+24,8)==new+16*n,'index')
            before = m.bytes_at(base,72)+m.bytes_at(new,18*n+16)+m.bytes_at(moved,96*count)
            offsets = []
            for i in range(count):
                address = bytes([child[0]^((i+1)%count)])+child[1:]
                token = ((i+1 if mixed else 71)<<57)+n-1+(i%2*n if mixed else 0)

                def query(pointer,address):
                    m.put_bytes(key,address)
                    m.put_bytes(arg,words(key,pointer,count))
                    return cpu.run(get,{x.RDI:base+24,x.RSI:token,x.RDX:arg})

                found = query(moved,address)
                check(new+8<=found<=new+16*n and m.read(found-8,8)==i,'hit')
                offsets.append(found-8-new)
                hits += 1
                if i<k:
                    check(query(rows,address)==0,'stale hit')
                    stale += 1
                if i==k:
                    for j in range(20):
                        bad = bytearray(address)
                        bad[j] ^= 128
                        check(query(moved,bytes(bad))==0,'false hit')
                        misses += 1
            check(before==m.bytes_at(base,72)+m.bytes_at(new,18*n+16)+m.bytes_at(moved,96*count),'write')
            print('bucket byte offsets',offsets)
print('hits changed stale',hits,misses,stale)
