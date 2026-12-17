"""Position tier store, synthetic outer B-trees and inner descriptors."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent/"position-store-ring"))
from compare import base, pack, expected, inspect, compare


def cases():
    # Construct in order, recording output at insertion. No search in oracle.
    for height, width in [(0,n) for n in range(12)] + [(1,1),(1,6),(1,11),(2,1)]:
        data = bytearray([165])*96
        hits = {}
        def build(level, n):
            node = len(data)
            data.extend(bytes([165])*(0x2f8+8*(n+1) if level else 0x2f8))
            pack("<H",data,node+0x2f6,n)
            for i in range(n+1):
                if level:
                    child = build(level-1,5)
                    pack("<Q",data,node+0x2f8+i*8,base+child)
                if i==n:
                    break
                j = len(hits)
                key = 50 if not j else (2**31-40+j*2)
                scale = 1+j
                value = node+64*i
                pack("<I",data,node+0x2c8+i*4,key)
                pack("<QQ",data,value+8,key+7,j+77)
                row = len(data)
                if j%2:
                    # Tree descriptor pointing to a single inner leaf.
                    data.extend(bytes(0x1c8))
                    pack("<4Q",data,value+24,1<<63,base+row,0,1)
                    data[row+24] = scale
                    data[row+0x1c2] = 1
                else:
                    data.extend(bytes(40))
                    pack("<4Q",data,value+24,1,base+row,0,1)
                    data[row+32] = scale
                pack("<Q",data,value+56,2**64-1-j)
                hits[key] = expected((key+7,j+77,base+value+24,2**64-1-j),scale)
            return node
        root = build(height,width)
        pack("<4Q",data,48,1<<63,base+root,height,len(hits))
        for k in sorted(set([50,51,2**32-1,*hits,*[x+1 for x in hits]])):
            yield k,3,data,hits.get(k,"Diagnostic")
        if height:
            # Root equality must return without following any child.
            cut = data[:]
            cut[root+0x2f8:root+0x300+8*width] = bytes(8*(width+1))
            for k,v in hits.items():
                if int(v.split()[2]) in range(base+root,base+root+width*64):
                    yield k,3,cut,v
            yield 50,3,cut,"Snapshot"
    for root,height,n,child,length in [
        (0,0,0,0,0),(96,0,12,0,760),(96,0,0,0,759),
        (96,1,0,96,768),(96,1,0,0,760),(96,64,0,0,760),
        (96,1,0,9999,768)]:
        data = bytearray(96+length)
        pack("<4Q",data,48,1<<63,base+root if root else 0,height,0)
        if length>=760:
            pack("<H",data,96+0x2f6,n)
        if length>=768:
            pack("<Q",data,96+0x2f8,base+child)
        yield 50,0,data,"Snapshot" if root else "Diagnostic"


if __name__ == "__main__":
    inspect()
    compare(list(cases()))
