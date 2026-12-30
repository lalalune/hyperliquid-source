"""MIT. Verify the selected stake call graph in a single rebuilt archive."""
import contextlib
import io
import runpy
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")
p = Path(__file__).parent.parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    baseline = runpy.run_path(str(p/'quorum-fold-join/check.py'))
assert log.getvalue() == (p/'quorum-fold-join/trace.log').read_text(encoding="utf-8")
old = baseline['old']
w, read, refs, sha, frames = (old[k] for k in ('w','read','refs','sha','frames'))
print('RE-008 #3926',old['ctx']['digest'], 'baseline reproduced')
print(baseline['line'])
for slot, addr in [(0x64a3718,0x43a956),(0x64a2068,0x43a956),(0x64df830,0x1680c10)]:
    old['relative'](slot,addr)


def archive(name):
    print(name,sha((w/(name+'.rs')).read_bytes()))
    objects = []
    for f in sorted((w/'a'/name).iterdir()):
        if f.suffix in ('.o','.rlib'):
            assert f.read_bytes() == (w/'b'/name/f.name).read_bytes()
            print(f.name,sha(f.read_bytes()))
        if f.suffix == '.o':
            objects.append(ELFFile(f.open('rb')))
    assert len(objects) == 10
    return objects


def find(objects, label):
    (obj, sym), = [(a,s) for a in objects
                   for s in (a.get_section_by_name('.symtab').get_symbol_by_name(label) or [])
                   if s['st_shndx'] != 'SHN_UNDEF']
    return obj, obj.get_section(sym['st_shndx']), sym


def location(objects, label, dst):
    obj, sec, sym = find(objects,label)
    assert sym['st_value'] == 0 and sec.data() == read(dst,24)
    ptr, = refs(obj,sec.name)
    assert ptr[:2] == (0,1) and ptr[3] == 0
    _, pool, sym = find(objects,ptr[2])
    start = sym['st_value']
    path = pool.data()[start:start+sym['st_size']]
    assert len(path) == struct.unpack_from('<Q',sec.data(),8)[0]+1
    assert path == read(0x43a956,len(path)) and path.endswith(b'btree/navigate.rs\0')
    print(ptr,sec.data().hex(),path)


def compare(objects, label, va, n, goals):
    obj, sec, sym = find(objects,label)
    assert sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0
    assert n == sym['st_size'] == sec.data_size
    pin = f'pc={va:016x}..{va+n:016x}'
    assert frames.count(pin.encode()) == 1
    raw = sec.data()
    target = read(va,n)
    print(pin,label,raw.hex())
    out = bytearray(raw)
    edges = {}
    for r,(offset,kind,tag,dst) in zip(refs(obj,sec.name),goals,strict=True):
        off,t,key,add = r
        assert (off,t,add) == (offset,kind,-4) and tag in key
        assert edges.setdefault(dst,key) == key
        print(r,hex(dst))
        if dst in (0x64a3718,0x64a2068):
            location(objects,key,dst)
        if dst == 0x64dfb50:
            assert key == 'memcmp'
        struct.pack_into('<i',out,off,dst+add-va-off)
    print('target',target.hex())
    assert out == target, [i for i in range(n) if out[i]!=target[i]][:10]
    for i in range(n):
        bad = out.copy()
        bad[i] ^= 1
        assert bad != target
    print('raw',sum(x==y for x,y in zip(raw,target)),'placed and flips',n,sha(out))
    return edges


def selection(objects):
    stake, selected, total = 0x4d3e1a0,0x4e44c00,0x4e406f0
    tree, ring, mem = 0x5138730,0x57f54e0,0x64dfb50
    name = old['bindings'][stake]
    edges = compare(objects,name,stake,365,[
        (110,2,'.data.rel.ro',0x649cd70),(120,4,'sat_sum',selected),
        (310,2,'.data.rel.ro',0x649cd58),(320,4,'sat_sum',total)])
    assert edges[selected] != edges[total]
    calls = compare(objects,edges[selected],selected,515,[
        *((i,4,'4next17h',tree) for i in (73,129,166)),
        (291,9,'memcmp',mem),(423,4,'binary_search_by',ring)])
    compare(objects,calls[tree],tree,534,[
        (507,2,'anon',0x64a3718),(513,9,'unwrap_failed',0x64df830),
        (522,2,'anon',0x64a2068),(528,9,'unwrap_failed',0x64df830)])
    compare(objects,calls[ring],ring,459,[
        (i,9,'memcmp',mem) for i in (68,180,264,369,412)])
    return edges[total]


objects = archive('ring')
other = selection(objects)
print('total unmatched',other,find(objects,other)[1].data_size)
assert find(objects,other)[1].data_size == 369
