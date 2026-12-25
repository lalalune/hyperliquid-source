# SPDX-License-Identifier: MIT
"""Follow the rebuilt wide projection into RawVec and the four jemalloc cells."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import struct

with contextlib.redirect_stdout(io.StringIO()):
    old = runpy.run_path(str(Path(__file__).parent.parent/'quorum-reserve-sort/check.py'))
wide = old['wide']
w = wide['ctx']['w']
resolve, edge, compare, refs, read, sha = (wide[k] for k in
    ('resolve','edge','compare','refs','read','sha'))
print('RE-008 #3926 Linux x86-64',wide['ctx']['digest'])
print('joined',sha((w/'joined.rs').read_bytes()),'grow',sha((w/'grow.rs').read_bytes()))


def record(pair):
    obj, sec = pair
    rows = list(refs(obj,sec.name))
    print('growth',sec.data_size,rows,sec.data().hex())
    return rows


before = record(old['grow'])
assert any(n=='memcpy' for _,_,n,_ in before)
assert any('je_sdallocx' in n for _,_,n,_ in before)
fields = [(0x6f,9,'_rjem_rallocx',0x64df580),(0x7d,9,'_rjem_realloc',0x64df588),
          (0xa8,9,'_rjem_mallocx',0x64df590),(0xb3,9,'_rjem_malloc',0x64df480)]
for path in ('grow/local','grow'):
    objects = wide['objects']
    objects.clear()
    for p in sorted((w/'a'/path).glob('*.o')):
        assert p.read_bytes()==(w/'b'/path/p.name).read_bytes()
        objects.append(wide['ELFFile'](p.open('rb')))
    assert len(objects)==6
    print(path,'six repeated vote objects identical')
    projection = resolve(wide['names'][0])
    if path=='grow/local':
        reserve = resolve(edge(projection,0x4ec,'do_reserve_and_handle'))
    else:
        reserve = resolve(edge(projection,0x4fc,'do_reserve_and_handle'))
    grow = resolve(edge(reserve,96,'finish_grow'))
    if path=='grow/local':
        assert grow[1].data_size==239
        rows = record(grow)
        assert len(rows)==5 and 'no_alloc_shim' in rows[2][2]
        continue
    compare(reserve,0x231e050,142,[(19,9,'handle_error',0x64df498),
            (96,4,'finish_grow',0x231dc90),(138,9,'handle_error',0x64df498)])
    compare(grow,0x231dc90,233,fields)

catalogue = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())
slots = {cell:(name,dest) for (_,_,name,cell),dest in zip(fields,
         [0x635a790,0x635a7a0,0x63577f0,0x6355830],strict=True)}
for r in old['elf'].get_section_by_name('.rela.dyn').iter_relocations():
    cell = r['r_offset']
    if cell not in slots:
        continue
    name,dest = slots.pop(cell)
    assert r['r_info']==8 and r['r_addend']==dest and read(cell,8)==bytes(8)
    (row,) = [x for x in catalogue['windows'] if x['start']==dest and x['label'].endswith(' '+name)]
    assert sha(read(dest,row['bytes']))==row['target_body_sha256']
    print('RELATIVE',struct.pack('<QQq',cell,8,dest).hex(),hex(dest),name,
          row['bytes'],row['target_body_sha256'])
assert not slots
