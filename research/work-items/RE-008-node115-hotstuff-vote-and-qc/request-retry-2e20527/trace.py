"""Static request timing oracle using node #115 cycle tables."""
from bisect import bisect_right
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
import runpy

assert __debug__
here = Path(__file__).resolve().parent
r = runpy.run_path(str(here.parent/'ancestor-batch-exclusion/trace.py'))
edges = {
    0x2e14433: ('call','0x2e20050'),
    0x2e07f95: ('call','0x2e20050'),
    0x2e20527: ('movsd','xmm0, qword ptr [rip - 0x29c727f]'),
    0x2e2052f: ('call','qword ptr [rip + 0x36c0a3b]'),
    0x2e2058a: ('call','qword ptr [rip + 0x36c09e8]'),
    0x2e20628: ('call','qword ptr [rip + 0x36c0472]'),
    0x2e20630: ('je','0x2e20658'),
    0x2e20660: ('lea','rbx, [rip - 0x29b8c97]'),
    0x2e206a6: ('jne','0x2e2096c'),
    0x2e206b2: ('jne','0x2e2096c'),
    0x15eda77: ('jae','0x15edae7'),
    0x162a9d4: ('jg','0x162aa0c'),
    0x162aa0c: ('add','esi, 0xc4653600'),
    0x1629100: ('jbe','0x162929c'),
}
r['record']([(0x2e07a00,0x2e08745),(0x2e13ea0,0x2e153c9),(0x2e20050,0x2e20afe),
             (0x15ed960,0x15edb81),(0x162a9a0,0x162ab02),(0x16290d0,0x16292fc)],
            [(0x2e07f88,0x2e07f9a),(0x2e1442d,0x2e14438),(0x2e204f9,0x2e206da),
             (0x15ed960,0x15ed96e),(0x15eda39,0x15eda79),(0x15edae7,0x15edb6e),
             (0x162a9a0,0x162aaa2),(0x16290d0,0x16292ae)],edges,[(a,-1) for a in edges])
for slot,fn in [(0x64e0f70,0x15ed960),(0x64e0f78,0x162a9a0),(0x64e0aa0,0x16290d0)]:
    print(next(x for x in r['relocs'].splitlines() if x.startswith(f'{slot:016x} ')
               and 'R_X86_64_RELATIVE' in x and x.endswith(f' {fn:x}')))
data = r['data']
assert any('.rodata ' in l and '0000000000430400 430400' in l for l in r['headers'].splitlines())
for a,n in [(0x4592b0,8),(0x4679d0,12),(0x46bcaa,401),(0x46be3b,400)]:
    print(hex(a),data[a:a+n].hex())
delta, = unpack_from('<d', data,0x4592b0)
assert delta == 1.0
maximum = unpack_from('<iII',data,0x4679d0)
starts = [365*i+n for i,n in enumerate(data[0x46bcaa:0x46be3b])]
flags = data[0x46be3b:0x46be3b+400]
assert starts[-1] == 146097

def stamp(day,second,nanos):
    cycle, index = divmod(day,starts[-1])
    year = bisect_right(starts,index)-1
    y = cycle*400+year
    if y > 262142:
        return maximum
    return ((y<<13) | ((index-starts[year]+1)<<4) | flags[year],second,nanos)

cases, expected = [], []
for year in [-262143,*range(-400,401),2023,262142]:
    cycle, y = divmod(year,400)
    for ordinal in [starts[y],starts[y+1]-2,starts[y+1]-1]:
        day = cycle*starts[-1]+ordinal
        for sec,ns in [(0,1),(86398,999999999),(86399,1),(86399,1000000007),(86399,1999999999)]:
            previous = stamp(day,sec,ns)
            carry, second = divmod(sec+int(delta),86400)
            limit = stamp(day+carry,second,ns%10**9)
            for current in [previous,(*limit[:2],limit[2]-1),limit]:
                cases.append(' '.join(map(str,(*previous,*current)))+'\n')
                expected.append('1 91' if current < limit else '2 92')
payload = ''.join(cases).encode()
print('inputs',len(cases),sha256(payload).hexdigest(),'accepted',expected.count('2 92'))
print(check_output(['rustc','+1.95.0','-V'],text=True).strip())
for _ in range(2):
    with TemporaryDirectory() as tmp:
        check_output(['cargo','+1.95.0','build','--release','--offline','--locked','--target-dir',tmp,
                      '--manifest-path','src/node115-consensus/Cargo.toml'])
        lib = Path(tmp)/'release'
        exe = Path(tmp)/'check'
        check_output(['rustc','+1.95.0','--edition=2024','-O',here/'check.rs',
                      '-L',f'dependency={lib}/deps','--extern',f'node115_consensus={lib}/libnode115_consensus.rlib',
                      '-o',exe])
        out = check_output([exe],input=payload)
        assert out.decode().splitlines() == expected
        print('matches',len(cases),sha256(out).hexdigest())
