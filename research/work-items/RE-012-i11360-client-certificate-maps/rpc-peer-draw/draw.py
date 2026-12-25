"""Supply synthetic buffered words directly to the peer shuffle's draw helper."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'rpc-peer-shuffle'))
from shuffle import X, REF, DRAW, choose, completed, compare, native, require


def main():
    image = X.load_image()
    m = completed(image)
    m.real |= {DRAW}
    seen,rows = set(),[]
    for n in range(2,11):
        words = [0x80010000+i*257 for i in range(n+1)]
        # At pivot the low product equals the first rejected multiple of n.
        pivot = 1 << (64-n.bit_length())
        for first in [0,pivot-1,pivot,pivot+1,2**63,2**64-1]:
            for head in [0,n]:
                for cursor in [0,1,64-2*n]:
                    # A guaranteed zero after the probe, then alternate upper
                    # and lower half choices with no further retries.
                    stream = [first,0]+[(1<<63 if i%2==0 else 0) for i in range(n-2)]
                    m.memory.write(REF+0x110,8,cursor)
                    for i,x in enumerate(stream):
                        m.memory.write(REF+16+cursor*4+i*8,8,x)
                    result = choose(m,head,n,words,None,seen)
                    end = m.memory.read(REF+0x110,8)
                    require(end in (cursor+2*n-2,cursor+2*n),'consumption')
                    output = f'{end} {result}'
                    rows.append(([n,head,cursor,*words,*stream],output))
                    print(n,head,cursor,first,output)
    require({DRAW,0x5a8a3e4,0x5a8a4e9,0x56460ee,0x5a854ea} <= seen,'call chain')
    compare(sys.argv[1],rows)
    native(image,{image.fde(a)[0] for a in seen},seen)


if __name__=='__main__':
    main()
