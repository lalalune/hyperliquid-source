"""RE-008. Decode only the observed pcrel FDE and ULEB128 call-site formats."""
import sys, struct, hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import v, inspect, ops

def sites(data):
    assert data[:2]==b'\xff\x9b' and data[3]==1 and data[4]<128
    it=iter(data[5:5+data[4]])
    def number():
        value=0
        for shift in range(0,64,7):
            byte=next(it)
            value|=(byte&127)<<shift
            if byte<128:
                return value
        raise ValueError
    rows=[]
    while True:
        try:
            start=number()
        except StopIteration:
            return rows
        rows.append((start,number(),number(),number()))

def table(base):
    addr,off,n=v.sections['.eh_frame_hdr']
    entry=v.b.find(struct.pack('<i',base-addr),off+12,off+n)
    assert entry>=off+12 and (entry-off-12)%8==0
    fde=addr+struct.unpack_from('<i',v.b,entry+4)[0]
    data=v.read(fde,21)
    assert fde+8+struct.unpack_from('<i',data,8)[0]==base and data[16]==4
    pos=fde+17+struct.unpack_from('<i',data,17)[0]
    raw=v.read(pos,5+v.read(pos,5)[4])
    print(hex(base),hex(fde),data.hex(),hex(pos),raw.hex(),sites(raw))
    return raw

def check(base, expected):
    raw=table(base)
    def resolve(blob):
        actual=[]
        for start,length,pad,action in sites(blob):
            if pad:
                assert base+pad in ops
                calls=[pc for pc,i in ops.items() if base+start<=pc<base+start+length and i.mnemonic=='call']
                pc,=calls
                actual.append((pc,base+pad,action))
        return actual
    assert resolve(raw)==expected
    # A changed landing offset must fail even when it hits an instruction.
    bad=bytearray(raw)
    i=5
    for _ in range(2):
        while bad[i]&128:
            i+=1
        i+=1
    bad[i]^=1
    try:
        result=resolve(bad)
    except AssertionError:
        result=None
    assert result!=expected
    print('corrupt pad rejected',hex(base))

if __name__=='__main__':
    for base,sha in [
        (0x5a44710,'d723d8767bfb47b63c92594ef4966535bcc8b4b8b5cb187bd68c0ada52903fdc'),
        (0x5a54600,'fe7e864c297230c33768a1b261ee4e3dfb5cc6dd568fd0cd77126a70f9401f2d'),
        (0x5a4c300,'ed407534d0b8b1dc4e96759c6960c0b92c6b3fc41a17460c84bbdedd9f2fe8e2')]:
        inspect(base,None)
        assert hashlib.sha256(v.read(base,v.fde(base)[1]-base)).hexdigest()==sha
    for base in [0x5a4c3b0,0x5a4fc50,0x5a59df0,0x5a8d7c0]:
        inspect(base,None)
    check(0x5a4c3b0,[(0x5a4c446,0x5a4c4a3,0),(0x5a4c4ad,0x5a4c4ba,1)])
    check(0x5a4fc50,[(0x5a4fcc2,0x5a4fdeb,0),(0x5a4fdf8,0x5a4fe05,1)])
    check(0x5a59df0,[(0x5a59e1f,0x5a59eeb,0),(0x5a59ef8,0x5a59f05,1)])
    check(0x5a8d7c0,[(0x5a8d7e4,0x5a8d826,0),(0x5a8d7f0,0x5a8d821,0),(0x5a8d830,0x5a8d85a,1)])
    for pc,dest in [(0x5a4c4ad,0x5a44710),(0x5a4fdf8,0x5a54600),(0x5a59ef8,0x5a4c300),
                    (0x5a8d830,0x5a59df0),(0x5a4471f,0x524e570),(0x5a546a6,0x51dda90),(0x5a4c396,0x51dda90)]:
        assert ops[pc].operands[0].imm==dest
