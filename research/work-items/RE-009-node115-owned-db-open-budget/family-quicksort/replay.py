"""RE-009 #3910: compare both family quicksort candidates without masks."""
import io
import json
import runpy
import struct
import subprocess as sp
import tempfile
from pathlib import Path

assert __debug__
base = Path(__file__).resolve().parent.parent
p = runpy.run_path(str(base/'pair-collector/replay.py'))
f = p['f']
table = runpy.run_path(str(base/'pair-reserve/replay.py'))['table']
va = 0x5c3fd30
dest = {'memcmp':0x64dfb50, 'memcpy':0x64df508, 'median3_rec':0x5c411d0,
        '9quicksort':0x64ec440, '5drift4sort':0x5c41840, 'sort4_stable':0x5c3fa30,
        'panic_fmt':0x64df6b8, 'panic_on_ord_violation':0x64dfb58,
        'slice_index_fail':0x64df570, '_Unwind_Resume':0x63f0a50}
f.resolved.update({0x64ec440:va, 0x64df6b8:0x1680e80, 0x64dfb58:0x1686060, 0x64df570:0x16817e0})
f.report()
seen = set()
for line in f.r['output']('readelf','-Wr',f.r['node']).splitlines():
    if line.startswith(('00000000064dfb50 ', '00000000064df508 ')):
        print(line)
        seen.add(int(line.split()[0],16))
        assert 'R_X86_64_GLOB_DAT' in line and ('memcmp@' if '64dfb50 ' in line else 'memcpy@') in line


assert seen=={0x64dfb50,0x64df508}


def check_data(a, data, bias=0):
    target = f.raw[a-bias:a-bias+len(data)]
    assert data==target
    for k in range(len(data)):
        bad = bytearray(data)
        bad[k] ^= 1
        assert bad!=target
    print('data',hex(a),data.hex(),'rejected',len(data))


def ref(e,r):
    sym = e.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
    assert sym['st_value']==0
    return e.get_section(sym['st_shndx'])


def panic(e,r):
    sec = ref(e,r)
    data = sec.data()
    k = r['r_offset']
    if k==2785:
        assert data==b'mid > len'
        check_data(0x944406,data)
        return 0x944406
    a = {2792:0x64c0ea0,2834:0x64c0eb8}[k]
    ptr, = e.get_section_by_name('.rela'+sec.name).iter_relocations()
    assert ptr['r_info_type']==1 and ptr['r_offset']==ptr['r_addend']==0
    assert f.slots[a]==0x440d59
    zero,n,line,col = struct.unpack('<QQII',data)
    path = ref(e,ptr).data()
    assert zero==0 and n==95 and path[n:]==b'\0'
    print('location',line,col,path[:n].decode())
    check_data(a,data,0x2000)
    check_data(f.slots[a],path[:n])
    return a


def measure(label,a,body,fields,required=True):
    target = f.extent(a)
    assert len(body)==len(target)
    print(label,hex(a),len(body),f.sha(body),body.hex())
    placed = bytearray(body)
    for k,kind,address in fields:
        assert body[k:k+4]==bytes(4)
        struct.pack_into('<i',placed,k,address-a-k-4)
        print('place',k,kind,hex(address))
    def differences(b):
        return [i for i,(x,y) in enumerate(zip(b,target)) if x!=y]
    print('raw differences',differences(body),'placed differences',differences(placed))
    print(label,'raw',len(body)-len(differences(body)),'placed',len(body)-len(differences(placed)))
    if required:
        assert placed==target
        for k in range(len(body)):
            bad = placed.copy()
            bad[k] ^= 1
            assert bad!=target
        print('rejected',len(body))
    return placed


def compare(e,s,a):
    for v,i in f.disasm(a).items():
        print(f"{v:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    fields = []
    for r in e.get_section_by_name('.rela'+s.name).iter_relocations():
        sym = e.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
        name = sym.name or ref(e,r).name
        k,kind = r['r_offset'],r['r_info_type']
        assert r['r_addend']==-4
        if kind==2:
            address = panic(e,r)
        else:
            address, = [v for key,v in dest.items() if key in name]
            assert kind==(9 if address in f.resolved or name in ('memcmp','memcpy') else 4)
        print('binding',k,name)
        fields.append((k,kind,address))
    placed = measure(s.name,a,s.data(),fields,a!=va)
    if a==va:
        diff = [i for i,(x,y) in enumerate(zip(placed,f.extent(a))) if x!=y]
        assert len(diff)==171
        print('candidate mismatch range',min(diff),max(diff))
    return fields


def census(fields):
    root = Path('research/work-items/RE-002-node115-rust-vendor-wave5-census')
    rec, = [r for r in json.loads((root/'census.json').read_text())['records'] if r['start']==va]
    assert rec['source_body_sha256']=='781607aeb683bb385e793829fa31b999aaec79d090e811b5293f192a73f25254'
    start = rec['source_offset']
    data = (root/'bodies.bin').read_bytes()[start:start+rec['end']-va]
    assert f.sha(data)==rec['source_body_sha256']
    mapped = []
    for r,(k,kind,address) in zip(rec['relocations'],fields,strict=True):
        assert r==dict(offset={346:354,449:457}.get(k,k),kind=kind,width=4,addend=-4)
        mapped.append((r['offset'],kind,address))
    placed = measure(rec['symbol'],va,data,mapped)
    for k,address in [(2792,0x64c0eb8),(1020,0x64ec448)]:
        bad = placed.copy()
        struct.pack_into('<i',bad,k,address-va-k-4)
        assert bad!=f.extent(va)
        print('rejected substitution',k,hex(address))


with tempfile.TemporaryDirectory(dir='work') as tmp:
    root = Path(tmp)
    original = list(p['build'](root))
    old, = [s for e,s in original if '9quicksort' in s.name]
    print('before',len(old.data()),f.sha(old.data()))
    new = root/'two'
    new.mkdir()
    for src in ['app.rs','pairs.rs']:
        (new/src).write_bytes((root/src).read_bytes())
    common = ['rustc','--edition=2021','-O','-Coverflow-checks=yes','-Ccodegen-units=2']
    for cmd in [common+['--crate-type=rlib','-Cembed-bitcode=yes','pairs.rs'],
                common+['--crate-type=staticlib','-Clto=thin','--extern','pairs=libpairs.rlib','app.rs'],
                ['ar','x','libapp.a']]:
        print(*cmd)
        sp.run(cmd,cwd=new,check=True)
    sections = []
    for obj in sorted(new.glob('*pairs*.o')):
        elf = f.ELFFile(io.BytesIO(obj.read_bytes()))
        sections.extend((elf,s) for s in elf.iter_sections() if s.name.startswith('.text.'))
    assert not any('small_sort_general_with_scratch' in s.name for e,s in sections)
    drift, = [(e,s) for e,s in sections if '5drift4sort' in s.name]
    quick = p['child'](*drift,'9quicksort',sections)
    compare(*drift,0x5c41840)
    fields = compare(*quick,va)
    table(*quick,va,20)
    census(fields)
    for key in ('median3_rec','sort4_stable'):
        item, = [(e,s) for e,s in sections if key in s.name]
        if key=='median3_rec':
            candidate = item[1].data()
            print('two-unit pivot extent mismatch',len(candidate),f.sha(candidate),candidate.hex())
            assert len(candidate)!=len(f.extent(dest[key]))
            item, = [(e,s) for e,s in original if key in s.name]
            print('use separate 64-unit pivot')
        compare(*item,dest[key])
