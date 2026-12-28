# SPDX-License-Identifier: MIT
"""Follow both wide vote projections with exact iterator length."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

p = Path(__file__).parent.parent / 'quorum-grow-link'
with contextlib.redirect_stdout(io.StringIO()) as log:
    g = runpy.run_path(str(p / 'check.py'))
assert log.getvalue() == (p / 'trace.log').read_text(encoding="utf-8")
wide, w, read, refs, sha = (g[k] for k in ('wide','w','read','refs','sha'))
print('RE-008 #3926 Linux x86-64', wide['ctx']['digest'])
print('base', sha((w/'stepped.rs').read_bytes()))
old = g['projection'][1].data()
assert len(old)==1696
print('before', len(old), old[0x4e3:0x500].hex(),old[0x645:0x656].hex())
objects = wide['objects']
objects.clear()
for path in sorted((w/'a/hint').glob('*.o')):
    assert path.read_bytes() == (w/'b/hint'/path.name).read_bytes()
    print('repeat', path.name, sha(path.read_bytes()))
    objects.append(wide['ELFFile'](path.open('rb')))
assert len(objects) == 6
section = wide['row']['section']
(root,) = [(o, o.get_section_by_name(section)) for o in objects if o.get_section_by_name(section)]
for i, addr in [(0xe7,0x28aa136),(0x254,0x28aa2a3)]:
    assert wide['edge'](root,i,'from_iter') == wide['names'][0]
    wide['call'](addr,0x22bdfa0)
obj, sec = wide['resolve'](wide['names'][0])
raw = sec.data()
fields = list(refs(obj,sec.name))
print('after',len(raw),raw.hex())
print('fields',fields)
wide['frame'](0x22bdfa0,1177)
print('target',read(0x22bdfa0,1177).hex())
assert len(raw)==1208
for start,end,va,off,kind,role,dest in [
    (0xf8,0x137,0x22be0b6,0x133,9,'handle_error',0x64df498),
    (0x318,0x342,0x22be2b5,0x339,4,'do_reserve_and_handle',0x231e050),
    (0x42f,0x444,0x22be3be,0x440,4,'insertion_sort_shift_left',0x26c8910),
    (0x469,0x47a,0x22be3ea,0x476,9,'driftsort_main',0x64e4df8),
]:
    ((i,k,n,a),) = [r for r in fields if start <= r[0] < end]
    assert (i,k,a)==(off,kind,-4) and role in n
    out = bytearray(raw[start:end])
    target = read(va,len(out))
    print('slice',hex(start),hex(va),role,hex(dest),sum(x==y for x,y in zip(out,target)),len(out),out.hex(),target.hex())
    struct.pack_into('<i',out,i-start,dest+a-va-(i-start))
    assert out==target
    for j in range(len(out)):
        bad=out.copy()
        bad[j]^=1
        assert bad!=target
    print('placed',out.hex(),'rejected',len(out))
