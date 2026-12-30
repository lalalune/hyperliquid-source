"""MIT. RE-008 #3926. Compare terminal total-fold frames across Rust builds."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

p = Path(__file__).parent.parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    b = runpy.run_path(str(p/'quorum-selection-callees/check.py'))
# The parent asserts the fold trace and checks both archives twice. Its
# recorded selection rlib hashes vary here, so pin every object instead.
def object_trace(s):
    return [l for l in s.splitlines() if not l.startswith(('libbase.rlib ', 'libvote.rlib '))]


assert object_trace(log.getvalue()) == object_trace((p/'quorum-selection-callees/trace.log').read_text(encoding="utf-8"))
ctx = b['old']['ctx']
read, refs, index, h, disp, u32 = (ctx[k] for k in ('read','relocations','index','h','disp','u32'))
print('RE-008 #3926',ctx['digest'])
va, rule, table = 0x4e406f0, 0x4d3e1a0, 0x37d3c4
(target, entry), = index[va]
assert target == 0x1303734 and u32(read(target,4),0) == 32
cie = ctx['cleanup']
name = b['old']['bindings'][rule]
find = b['find']


def equal(at, raw, placed):
    data = read(at,len(raw))
    assert len(raw) == len(placed) and data == placed
    for i in range(len(data)):
        bad = bytearray(placed)
        bad[i] ^= 1
        assert bad != data
    print(hex(at), 'raw',sum(x==y for x,y in zip(raw,data)),raw.hex(),
          'placed and flips',len(data),data.hex())


def inspect(variant):
    objects = b['archive'](variant)
    edges = b['compare'](objects,name,rule,365,[
        (110,2,'.data.rel.ro',0x649cd70),(120,4,'sat_sum',0x4e44c00),
        (310,2,'.data.rel.ro',0x649cd58),(320,4,'sat_sum',va)])
    assert find(objects,edges[0x4e44c00])[1].data_size == 1021
    key = edges[va]
    b['compare'](objects,key,va,669,[
        (642,2,'anon',0x64a3718),(648,9,'unwrap_failed',0x64df830),
        (657,2,'anon',0x64a2068),(663,9,'unwrap_failed',0x64df830)])
    obj, sec, _ = find(objects,key)
    eh = obj.get_section_by_name('.eh_frame')
    data = eh.data()
    rel = list(refs(obj,'.eh_frame'))
    off, = [i-8 for i,t,s,a in rel if (t,s,a)==(2,sec.name,0)]
    origin = off+4-u32(data,off+4)
    assert origin+32 == off and u32(data,origin)==28
    assert eh['sh_addralign']==8 and len(data)%8==0
    assert off+4+u32(data,off)==len(data)
    src = data[off:]
    print('terminal',hex(off),'alignment',eh['sh_addralign'],'end',hex(len(data)),src.hex())
    label = '.gcc_except_table.'+key
    personality = 'DW.ref.rust_eh_personality'
    assert [r for r in rel if r[0]>=origin] == [
        (origin+19,2,personality,0),(off+8,2,sec.name,0),(off+17,2,label,0)]
    assert list(refs(obj,'.data.'+personality))==[(0,1,'rust_eh_personality',0)]
    common = bytearray(data[origin:off])
    common[19:23] = disp(ctx['slot'],cie+19)
    equal(cie,data[origin:off],common)
    lsda = obj.get_section_by_name(label).data()
    assert len(lsda)==16
    equal(table,lsda,lsda)
    pair = disp(va,h)+disp(target,h)
    equal(entry,pair,pair)
    out = bytearray(src)
    out[4:12] = struct.pack('<I',target+4-cie)+disp(va,target+8)
    out[17:21] = disp(table,target+17)
    assert u32(src,12)==669 and src[16]==4
    if variant=='total':
        assert len(src)==40 and out!=read(target,36)
        print('old unequal',out.hex())
    else:
        assert len(src)==36
        equal(target,src,out)
    return src


old = inspect('total')
new = inspect('stamp')
assert old[4:]==new[4:]+bytes(4)
print('same payload, four extra terminal DW_CFA_nop in baseline')
