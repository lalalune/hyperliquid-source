from collections import Counter
import hashlib
from pathlib import Path
import subprocess
import tempfile
from target import Source, b, image, special, here


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)



def compare(folder, inputs, expected):
    for profile in ('debug','release'):
        lib = Path('work/vault')/profile
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp)/'probe'
            subprocess.run(['rustc','--edition=2021',folder/'probe.rs','-L',f'dependency={lib}/deps',
                            '--extern',f'vaults={lib}/libvaults.rlib','-o',exe],check=True)
            out = subprocess.check_output([exe],input=''.join(inputs),text=True)
            diff = [i for i,(x,y) in enumerate(zip(out.splitlines(),expected,strict=True)) if x!=y]
            print(profile,len(inputs),len(diff),'differences',hashlib.sha256(out.encode()).hexdigest())
            if diff:
                i = diff[0]
                print(inputs[i],expected[i],out.splitlines()[i])
            assert not diff


if __name__=='__main__':
    source = Source()
    mutants = {}
    for va,old in [(0x446be48,0x88),(0x446be66,0x85),(0x446bf22,0x42)]:
        assert image.blob[image.offset(va)]==old
        mutants[hex(va)] = Source({va:old^1})
    inputs,expected,changed,counts = [],[],Counter(),Counter()
    hi,lo = b.INT_MAX,b.INT_MIN
    for i in range(1024):
        address = special[i%8]
        if i%16>=8:
            near = bytearray(address)
            near[i//16%20] ^= 1
            address = bytes(near)
        value = [None,1,99,100,101,hi,1<<63,b.U64][(i//16+i//128)%8]
        start = [100,100,lo,hi,1,0,-1,hi][i//128]
        size = [0,1,lo,hi,-7,6,-1,0][i%8]
        cap = [1,2,0,255,3,1,2,3][i//32%8]
        values = [1,2,1<<63]
        items = [(0,b.row_value(0,4,0,size)),(10007,b.row_value(256,0,0,1))]
        if i>=512:
            items.append((20000+i//16%4,b.row_value(0,1,0,[lo,hi,1,-1][i%4])))
        tree = i//64%2
        case = b.Case('source','tree' if tree else 'deque',items,values,start=start,
                      cap=5,head=4,height=0,chunks=[],mode=4,flag=0,capb=cap,junk=0)
        out = source.read(case,address,value)
        for name,mutant in mutants.items():
            changed[name] += mutant.read(case,address,value)!=out
        fields = [*address,int(value is not None),value or 0,tree,cap,start,len(values),*values]
        for key,data in items:
            fields += [key,*data[:4]]
        inputs.append(' '.join(str(x & b.U64) for x in fields)+'\n')
        expected.append(out)
        result,events = out.split()
        group = ('return' if result.isdigit() else result,events)
        if not counts[group]:
            print(i,inputs[-1].strip(),out)
        counts[group]+=1
    print(counts,changed)
    assert _strict_all(changed.values())
    compare(here,inputs,expected)
