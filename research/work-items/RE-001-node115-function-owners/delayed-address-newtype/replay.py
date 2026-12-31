"""Static node #115 Address writer placement. Run at repository root."""
import runpy
import struct
from pathlib import Path

a = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                      'borrowed-children-finish/replay.py'))['a']
packet = Path('research/work-items/RE-010-alt-action-serializers')
records = (packet/'comparison.json').read_bytes()
blob = (packet/'bodies.bin').read_bytes()
print('RE-010 comparison and bodies', a.sha(records), a.sha(blob), flush=True)
assert a.sha(records)=='250123f56244dd94c00a882bb4135c7c326d79540308b78932913c22567f2208'
assert a.sha(blob)=='835593cf48c2a8498ffbd85660a1592aa1d29e88d677c557b1f3be810a4f48e3'
slot, fmt, error = 0x64e4d08, 0x2eabb50, 0x5f3c3c
rel, = [r for r in a.elf.get_section_by_name('.rela.dyn').iter_relocations()
        if r['r_offset']==slot]
print('formatter',rel.entry, flush=True)
assert (rel['r_info'],rel['r_addend'])==(8,fmt)
a.body(fmt,398)
assert 'to_hex_raw' in a.windows[fmt]['label']


def place(va, raw, relocs, destinations):
    placed = bytearray(raw)
    for r,d in zip(relocs,destinations,strict=True):
        off = r['offset']
        assert raw[off:off+4]==bytes(4)
        struct.pack_into('<i',placed,off,d+r['addend']-va-off)
    return placed


def formatter(ix,site):
    call = ix[site]
    assert call.bytes[:2]==b'\xff\x15' and site+6+call.disp==slot
    args = [i.op_str for i in ix.values() if site-16<=i.address<site]
    assert all(x in args for x in ['esi, 0x2a','ecx, 0x14','r8d, r8d'])
    print('format',hex(site),args, flush=True)


for va,writer,parent,field,key,site,inline,src,other,send in [
    (0x2277b70,0x25e8750,0x2755900,0x275599b,0x27559a2,0x27559b6,
     0x4d75be0,0x4d75c7b,0x4d75ca6,0x57cf860),
    (0x226e3e0,0x25e8bf0,0x2755c50,0x2755c93,0x2755ce2,0x2755cf4,
     0x4d75830,0x4d75873,0x4d758e3,0x57cf5d0)]:
    row = {i.address:i for i in a.body(parent)}
    a.trace(i for k,i in row.items() if field<=k<=site+5)
    a.call(row.values(),site,va)
    assert row[field].op_str=='r8, [r14 + 0x110]'
    assert row[site-8].op_str=='ecx, 7'
    p = a.ref(row[key])
    name = a.image[p:p+7]
    assert name==b'Address'
    print(hex(p),name, flush=True)
    ix = {i.address:i for i in a.body(va,219)}
    a.trace(ix.values())
    assert ix[va+25].op_str=='rcx, 0xa' and ix[va+29].op_str==hex(va+60)
    special = ix[va+31].bytes[-8:] + ix[va+48].bytes[3:5]
    assert special==b'_ExtStruct' and ix[va+58].op_str==hex(va+149)
    assert len(name)!=len(special)
    for off in (96,185):
        formatter(ix,va+off)
        assert ix[va+off-6].op_str=='rdx, r8'
    a.call(ix.values(),va+108,writer)
    assert ix[va+105].op_str=='rsi, rax'
    assert a.ref(ix[va+198])==error
    peer = {i.address:i for i in a.body(inline)}
    a.trace(i for k,i in peer.items() if src<=k<=other+12)
    assert peer[src].op_str=='rdx, [r14 + 0x110]'
    formatter(peer,other)
    assert peer[other+9].op_str=='rsi, rax'
    a.call(peer.values(),other+12,send)
    for v in (writer,send):
        a.body(v)
        assert 'write_str' in a.windows[v]['label']
    r, = [r for r in a.json.loads(records)['records'] if r['start']==va]
    print(r, flush=True)
    assert r['end']==va+219 and r['symbol'].endswith('serialize_newtype_struct')
    raw = blob[r['source_offset']:r['source_offset']+219]
    assert a.sha(raw)==r['source_body_sha256']
    print('source',raw.hex(), flush=True)
    relocs = r['relocations']
    assert [(x['offset'],x['width'],x['kind'],x['addend']) for x in relocs]==[
        (98,4,9,-4),(109,4,4,-4),(187,4,9,-4),(201,4,2,-4)]
    refs = r['refers']
    assert refs[0]==refs[2] and refs[0][1].endswith('to_hex_raw')
    assert refs[1][1].endswith('write_str')
    assert refs[3]==['bytes',a.image[error:error+14].hex()]
    assert a.image[error:error+14]==b'expected tuple'
    target = a.image[va-4096:va-4096+219]
    plan = [slot,writer,slot,error]
    placed = place(va,raw,relocs,plan)
    assert placed==target
    for j in range(4):
        bad = plan.copy()
        bad[j] += 1
        assert place(va,raw,relocs,bad)!=target
    assert place(va,raw,relocs,[slot,send,slot,error])!=target
    for j in range(219):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad!=target
    print(hex(va),list(map(hex,plan)),'raw',sum(x==y for x,y in zip(raw,target)),
          'placed',len(placed),'rejected',224, flush=True)
