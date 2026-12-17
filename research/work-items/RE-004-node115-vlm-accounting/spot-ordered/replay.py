"""Compare ordered spot entries to static #115 Iter::next pointer pairs."""
import contextlib, hashlib, io, runpy, subprocess as sp, sys
from pathlib import Path

assert __debug__
here = Path(__file__).resolve().parent
sys.path.insert(0, 'tools')
import token_decimal_scaling_115 as dec
cpu = dec.cpu
with contextlib.redirect_stdout(io.StringIO()):
    m = runpy.run_path(str(here.parent/'table-hash/replay.py'))
print('RE-004 #115 fees', m['digest'], m['cs'].__version__)
for cmd in ['rustc -V', 'cargo -V', 'python3 -V']:
    print(sp.check_output(cmd.split(), text=True).strip())
for f in ['src/lib.rs','src/spot_ordered.rs','tests/spot_ordered.rs','Cargo.lock']:
    print(f, hashlib.sha256((Path('src/node115-fees')/f).read_bytes()).hexdigest())
code = m['decode'](0x1213bf4, 0x37c4880, 0x37c4a94)
assert m['b'][0x3bf3e15:0x3bf3e1a].hex() == 'e866fabcff'
image = cpu.Image(m['b'])
state, root = 0x72100000, 0x72200000

def trace(height, width, corrupt=False):
    vm = dec.Recorder(image)
    vm.setup({})
    put = vm.put_mem
    count = (width+1)**(height+1)-1
    for i, x in enumerate([1,0,root,height,0,0,root,height,count]):
        put(state+i*8, x)
    for i in range(count//width):
        node = root+512*i
        parent, edge = divmod(i-1, width+1)
        put(node, root+512*parent if i else 0)
        put(node+360, edge if i else 0, 2)
        put(node+362, width, 2)
        for j in range(width+1):
            put(node+368+8*j, root+512*((width+1)*i+1+j))
    pairs = []
    for k in range(count+1):
        vm.pc = min(code)
        vm.set_reg(cpu.RDI, state)
        vm.set_reg(cpu.RSP, dec.STACK_TOP-160)
        for _ in range(500):
            if code[vm.pc].mnemonic == 'ret':
                break
            vm.step()
        else:
            raise AssertionError
        addr = vm.get(cpu.RAX,64)
        assert vm.read_mem(state+64,8) == max(0,count-1-k)
        if not addr:
            assert k == count
            return pairs
        v = vm.get(cpu.RDX,64)
        node, off = divmod(addr-root,512)
        key = node*16+(off-8)//8
        vn, vo = divmod(v-root,512)
        assert 0 <= node == vn < count//width and 8 <= off < 8+8*width
        assert off % 8 == 0 and vo == 96+3*(off-8)
        value = vn*16+(vo-96)//(8 if corrupt else 24)
        pairs.append((key, (1<<64)-1-value))
    raise AssertionError

expected = {}
bad = 0
for h,w in [(0,1),(0,11),(1,5),(2,5),(2,11)]:
    rows = trace(h,w)
    wrong = trace(h,w,True)
    bad += sum(a!=b for a,b in zip(rows,wrong,strict=True))
    for i,pair in enumerate(rows):
        expected[h,w,i] = pair
assert bad
for profile in [[],['--release']]:
    cmd = 'cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test spot_ordered ordered_matrix'.split()
    seen = set()
    for line in sp.check_output(cmd+profile+['--','--nocapture'],text=True).splitlines():
        if line.startswith('O '):
            h,w,i,key,amount = map(int,line[2:].split())
            assert (key,amount) == expected[h,w,i]
            if not profile:
                print(h,w,i,key,amount,*expected[h,w,i])
            seen.add((h,w,i))
    assert seen == expected.keys()
    print(profile,len(seen),'matched, wrong value stride mismatches',bad)
