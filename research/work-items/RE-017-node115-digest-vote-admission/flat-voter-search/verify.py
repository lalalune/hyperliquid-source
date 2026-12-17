"""Rebuild the two voter searches and place only their ELF memcmp relocations."""
from pathlib import Path
import hashlib
import runpy
import struct
import subprocess as sp
import tempfile

folder = Path(__file__).resolve().parent
shared = runpy.run_path(str(folder.parent/'flat-support-replacement'/'verify.py'))
binary = shared['binary']
data = shared['inputs']()
sha = lambda x: hashlib.sha256(x).hexdigest()
frames = sp.check_output(['readelf', '-wf', binary], text=True)
got = 0x64dfb50
line, = (s for s in sp.check_output(['readelf','-rW',binary], text=True).splitlines()
         if s.startswith(f'{got:016x} '))
assert 'R_X86_64_GLOB_DAT' in line and 'memcmp@GLIBC_2.2.5' in line
print(line)


def build(out, opt):
    obj = out/'votes.o'
    sp.run(['rustc','--edition=2024','--crate-name=votes','--crate-type=lib',
            '--emit=obj','-Copt-level='+str(opt),shared['src']/'lib.rs','-o',obj],check=True)
    rels = sp.check_output(['readelf','-rW',obj],text=True).split('\n\n')
    results = []
    for width in (20,32):
        group, = (g for g in rels if g.startswith("Relocation section '.rela.text.")
                  and 'locate'+str(width) in g.splitlines()[0])
        name = group.split("'")[1].removeprefix('.rela')
        block = out/'body'
        sp.run(['objcopy','--dump-section',name+'='+str(block),obj,out/'unused'],check=True)
        offsets = []
        for row in group.splitlines()[2:]:
            fields = row.split()
            assert fields[2] == 'R_X86_64_GOTPCREL' and fields[4:] == ['memcmp','-','4']
            offsets.append(int(fields[0],16))
        assert len(offsets) == 5
        results.append((block.read_bytes(),offsets))
    return results


with tempfile.TemporaryDirectory() as tmp:
    builds = []
    for k, opt in enumerate([3,3,2]):
        out = Path(tmp)/str(k)
        out.mkdir()
        builds.append(build(out,opt))
    assert builds[0] == builds[1]
    print('two optimized builds agree on sections and relocations')

for idx,(start,end,calls) in enumerate([
        (0x24c98a0,0x24c9a9d,[0x28b398a,0x28b3d1a,0x2dc09b8]),
        (0x24cbcb0,0x24cbe77,[0x28b3b46,0x28b3ea6,0x2dc0f88])]):
    bounds = f'pc={start:016x}..{end:016x}'
    assert bounds in frames
    print(bounds)
    for va in calls:
        ins, = shared['span'](data,va,va+5)
        assert ins.mnemonic == 'call' and ins.operands[0].imm == start
    target = data[start-4096:end-4096]
    raw, offsets = builds[0][idx]
    print('opt2 length',len(builds[2][idx][0]),'target',len(target))
    assert len(raw) == len(target)
    placed = bytearray(raw)
    for off in offsets:
        assert raw[off-2:off+4] == bytes.fromhex('ff1500000000')
        struct.pack_into('<i',placed,off,got-4-(start+off))
    print('GOTPCREL offsets',offsets,'raw sha256',sha(raw),'target sha256',sha(target))
    print('raw differing offsets',[i for i,(a,b) in enumerate(zip(raw,target)) if a!=b])
    print('placed differing offsets',[i for i,(a,b) in enumerate(zip(placed,target)) if a!=b])
    assert placed == target
    for pos in [0,*offsets,len(raw)-1]:
        bad = placed.copy()
        bad[pos] ^= 1
        assert bad != target
    print('rejected 7 corruptions, placed equal',len(target),'/',len(target))
    shared['span'](data,start,end)
