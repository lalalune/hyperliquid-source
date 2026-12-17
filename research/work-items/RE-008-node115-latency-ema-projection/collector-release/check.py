"""Compare compiler drop glue, including the two tail transfers in each FDE."""
import re
import runpy
import struct
import tempfile
from pathlib import Path

shared = runpy.run_path(str(Path(__file__).resolve().parents[1]/'collector-last-row/check.py'))
run, sha, node = (shared[k] for k in ('run','digest','NODE'))
src = shared['SRC']
slot = 0x64df4a0
tree = 0x5246190
rel, = [l for l in run('readelf','-rW',node).splitlines() if l.startswith('00000000064df4a0 ')]
assert rel.split()[2:] == ['R_X86_64_RELATIVE','635de30']
print(rel)
spec = {'discard': (0x4e4ea10,0x4e4ea37,0x4e3e201),
        'release': (0x4e4f740,0x4e4f768,0x4e3e213)}
targets = {name:shared['target'](a,b,[site]) for name,(a,b,site) in spec.items()}


def compile_pair(cpu):
    with tempfile.TemporaryDirectory() as tmp:
        lib = Path(tmp)/'libprojection.rlib'
        obj = Path(tmp)/'unit.o'
        run('rustc','--edition=2021','--crate-type=rlib','--crate-name=projection',
            '-O',src,'-o',lib)
        flags = ['rustc','--edition=2021','-Copt-level=2','-Ctarget-cpu='+cpu,
                 '-Ccodegen-units=1','--emit=obj']
        print(*flags,src.with_name('release.rs'))
        run(*flags,'--extern','projection='+str(lib),src.with_name('release.rs'),'-o',obj)
        results = {}
        for name in spec:
            sec = '.text.'+name
            out = Path(tmp)/name
            run('objcopy','-O','binary','-j',sec,obj,out)
            raw = out.read_bytes()
            records = [l.split() for l in run('objdump','-r','-j',sec,obj).splitlines()
                       if re.match('^[0-9a-f]{16} ',l)]
            print(name,sha(raw),raw.hex(),records)
            results[name] = raw,records
        return results


def place(name, result, dests):
    body, records = result
    start = spec[name][0]
    first, second = records
    assert first[1] == 'R_X86_64_PLT32' and 'release..Tree' in first[2]
    assert '4drop17h' in first[2] and first[2].endswith('-0x0000000000000004')
    assert second[1:] == ['R_X86_64_GOTPCREL','free_size-0x0000000000000004']
    code = bytearray(body)
    for row, dest, op in zip(records,dests,[b'\xe9',b'\xff\x25'],strict=True):
        i = int(row[0],16)
        assert code[i-len(op):i+4] == op+bytes(4)
        struct.pack_into('<i',code,i,dest-start-i-4)
    return code


generic = compile_pair('generic')
pair = compile_pair('znver3')
assert pair == compile_pair('znver3')
for name, target in targets.items():
    before = place(name,generic[name],[tree,slot])
    assert before != target
    code = place(name,pair[name],[tree,slot])
    assert code == target
    print(name,'length',len(code),'generic placed',sum(x==y for x,y in zip(before,target)),
          'znver3 raw',sum(x==y for x,y in zip(pair[name][0],target)),
          'placed',len(code),sha(code),code.hex())
    for dests in ([tree+1,slot],[tree,slot+8]):
        assert place(name,pair[name],dests) != target
    for i in range(len(code)):
        bad = code.copy()
        bad[i] ^= 1
        assert bad != target
    print('rejected two wrong destinations and',len(code),'single-bit changes')
