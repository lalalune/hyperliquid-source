"""MIT. RE-008 #3926. Follow the two compiler-selected fold definitions."""
import contextlib
import io
import runpy
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError('requires assertions')
p = Path(__file__).parent.parent
with contextlib.redirect_stdout(io.StringIO()):
    old = runpy.run_path(str(p/'quorum-weight-join/check.py'))
w, read, refs, sha, frames = (old[k] for k in ('w','read','refs','sha','frames'))
print('RE-008 #3926',old['ctx']['digest'])
for slot, addr in [(0x64a3718,0x43a956),(0x64a2068,0x43a956),(0x64df830,0x1680c10)]:
    old['relative'](slot,addr)
line, = [l for l in old['dyn'].splitlines() if l.startswith('00000000064dfb50 ')]
assert 'R_X86_64_GLOB_DAT' in line and 'memcmp@GLIBC_2.2.5' in line
print(line)
for name in ['total','selected']:
    print(name,sha((w/(name+'.rs')).read_bytes()))
    objects = []
    for f in sorted((w/'a'/name).iterdir()):
        if f.suffix in ('.o','.rlib'):
            assert f.read_bytes() == (w/'b'/name/f.name).read_bytes()
        if f.suffix == '.o':
            objects.append(ELFFile(f.open('rb')))
            print(f.name,sha(f.read_bytes()))
    assert len(objects) == (10 if name == 'total' else 14)

    def resolve(symbol):
        (obj, sym), = [(o,s) for o in objects
                       for s in (o.get_section_by_name('.symtab').get_symbol_by_name(symbol) or [])
                       if s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF']
        sec = obj.get_section(sym['st_shndx'])
        assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size
        print(symbol,sec.data_size,sha(sec.data()))
        return obj,sec

    for part, size in [('6quorum17h',798),('16share_has_quorum17h',511)]:
        before, symbol, sec = old['definition'](part,size)
        obj, now = resolve(symbol)
        assert now.data() == sec.data()
        for a,b in zip(refs(obj,now.name), refs(before,sec.name), strict=True):
            if a != b:
                assert a[:2] == b[:2] and a[0] in (359,727) and a[3] == b[3] == -4
                assert "dying_next" in a[2] and a[2].split(".llvm.")[0] == b[2].split(".llvm.")[0]
                print("drain rename",a,b)
                assert resolve(a[2])[1].data() == old["definition"](b[2])[2].data()
    before, symbol, sec = old['definition']('9ext_weigh17h',365)
    obj, rule = resolve(symbol)
    reloc = list(refs(obj,rule.name))
    print('weight',rule.data().hex(),reloc)
    if name == 'total':
        assert rule.data() == sec.data()
        assert [(a,b,d) for a,b,c,d in reloc] == [(a,b,d) for a,b,c,d in refs(before,sec.name)]
    else:
        assert rule.data_size == 358
    calls = [(off,label) for off,t,label,add in reloc if t == 4 and add == -4]
    assert [off for off,_ in calls] == ([120,320] if name == 'total' else [113,313])
    selected, total = [resolve(sym) for _,sym in calls]
    if name == 'total':
        assert selected[1].data_size == 1021
        o, body = total
        va, n = 0x4e406f0,669
        goals = [(642,2,0x64a3718),(648,9,0x64df830),(657,2,0x64a2068),(663,9,0x64df830)]
    else:
        assert total[1].data_size == 659
        o, body = selected
        va, n = 0x4e44c00,515
        goals = [(i,4,0x5138730) for i in (73,129,166)]+[(291,9,0x64dfb50),(423,4,0x57f54e0)]
    pin = f'pc={va:016x}..{va+n:016x}'
    assert frames.count(pin.encode()) == 1 and body.data_size == n
    raw = body.data()
    target = read(va,n)
    print(pin,raw.hex())
    out = bytearray(raw)
    for r, (offset,kind,dst) in zip(refs(o,body.name),goals,strict=True):
        off,t,label,add = r
        print(r,hex(dst))
        assert (off,t,add) == (offset,kind,-4)
        if t == 2:
            def data(symname):
                (owner,sym), = [(a,sym) for a in objects
                                for sym in (a.get_section_by_name('.symtab').get_symbol_by_name(symname) or [])
                                if sym['st_shndx'] != 'SHN_UNDEF']
                return owner, owner.get_section(sym['st_shndx']), sym
            owner, section, sym = data(label)
            assert sym['st_value'] == 0
            loc = section.data()
            ptr, = refs(owner,section.name)
            assert ptr[:2] == (0,1) and ptr[3] == 0
            _, pool, sym = data(ptr[2])
            start = sym['st_value']
            path = pool.data()[start:start+sym['st_size']]
            print(ptr, start, len(path))
            assert len(path) == struct.unpack_from('<Q',loc,8)[0]+1
            assert loc == read(dst,24) and path == read(0x43a956,len(path))
            assert path.endswith(b'btree/navigate.rs\0')
            print(loc.hex(),path)
        elif t == 9:
            assert ('unwrap_failed' in label if name == 'total' else label == 'memcmp')
        else:
            assert ('4next17h' in label if dst == 0x5138730 else 'lookup_ring' in label)
            resolve(label)
        struct.pack_into('<i',out,off,dst+add-va-off)
    assert out == target
    for i in range(n):
        bad = out.copy()
        bad[i] ^= 1
        assert bad != target
    print('raw equal',sum(a==b for a,b in zip(raw,target)),'placed and flips',n,sha(out),out.hex())
