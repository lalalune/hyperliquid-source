"""RE-009. Place complete listing receiver functions and exception records."""
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'drop-frames'))
from check_frames import Object, body, capture, digest, eh_frame_records, place, read, resolve, u32
from verify import import_name, relative

FREE = ('_rjem_sdallocx', 0x64df4a0)
RESUME = ('_Unwind_Resume', 0x63f0a50)
IO = ('std..io..error..Error', 0x14c4d00)
LAZY = ('LazyLock', 0x1553950)
PANIC = ('panic_in_cleanup', 0x64df4c0)
DROPS = {
    0x14cb850: ('11object_drop17', [LAZY, IO, FREE, IO, PANIC, FREE, RESUME]),
    0x14cbce0: ('17object_drop_front17', [LAZY, FREE, FREE, RESUME]),
    0x14c4d00: ('42drop_in_place$LT$std..io..error..Error', [FREE]*4+[RESUME]),
}


def collect(folder, specs):
    found = {}
    for path in sorted(Path(folder).glob('listing.listing*rcgu.o')):
        obj = Object(path.read_bytes())
        for sec,(name,raw,rels) in obj.functions.items():
            for va,(key,roles) in specs.items():
                if va == IO[1] and ".llvm." not in name:
                    continue
                if key not in name:
                    continue
                assert va not in found
                edges = list(obj.edges(sec))
                if va == 0x14cb850:
                    io_refs = {edges[i][3][0] for i in (1,3)}
                assert rels == [e[:3] for e in edges]
                for (off,k,a,(symbol,_,_)),(role,dst) in zip(edges,roles,strict=True):
                    assert role in symbol and a == -4
                    assert k == (9 if dst >= 0x6400000 else 2 if role == 'anon.' else 4)
                    assert raw[off:off+4] == bytes(4)
                eh = obj.data['.eh_frame']
                refs = {p:(k,a,s,v) for p,k,a,(_,s,v) in obj.edges('.eh_frame')}
                [start] = [p-8 for p,r in refs.items() if r == (2,0,sec,0)]
                table = '.gcc_except_table.' + name
                assert refs[start+17] == (2,0,table,0)
                cie = start+4-u32(eh,start+4)
                assert refs[cie+19] == (2,0,'.data.DW.ref.rust_eh_personality',0)
                assert not list(obj.edges(table))
                def record(pos):
                    return eh[pos:pos+4+u32(eh,pos)]
                found[va] = (name,raw,rels,record(cie),record(start),obj.data[table])
    if 0x14cb850 in specs:
        assert found[IO[1]][0] in io_refs and len(io_refs) == 1
    assert found.keys() == specs.keys()
    return found


def compare(node, specs):
    print('Python',sys.version.split()[0])
    builds = collect(sys.argv[1],specs)
    assert builds == collect(sys.argv[2],specs)
    frames = {f['start']:f for f in eh_frame_records(node.blob,node.sections)[1]
              if f['start'] in specs}
    rel = node.relative()
    assert rel[0x64efa28] == 0x5cad7b0 and rel[PANIC[1]] == 0x1680cab
    assert import_name(node,relative(node,RESUME[1],b'\xff\x25'),True) == RESUME[0]
    unique = {}
    size = diffcount = fields = 0
    for va,(key,roles) in specs.items():
        info = builds[va]
        name,raw,rels,*source = info
        target = body(node,va)
        linked = bytearray(raw)
        for (off,k,a),(role,dst) in zip(rels,roles,strict=True):
            struct.pack_into('<i',linked,off,dst+a-va-off)
            assert resolve(target,va,off) == dst
        assert linked == target
        diff = [p for p,b in enumerate(raw) if b != target[p]]
        size += len(raw)
        diffcount += len(diff)
        fields += len(rels)
        print(json.dumps(dict(start=va,end=va+len(raw),symbol=name,source=raw.hex(),
              target=target.hex(),source_sha256=digest(raw),target_sha256=digest(target),
              relocations=rels,refs=roles,raw_difference_offsets=diff),sort_keys=True))
        f = frames[va]
        assert f['cie'] == 0x103d604
        placed = place(info,f)
        for tag,orig,data in zip(('cie','fde','lsda'),source,placed,strict=True):
            addr = f[tag]
            assert read(node,addr,len(data)) == data
            print(tag,hex(addr),orig.hex(),data.hex())
            if addr in unique:
                assert tag == 'cie' and unique[addr] == data
            unique[addr] = data
        unique[va] = linked
        for field in ('cie','fde','lsda','start'):
            shift = dict(f)
            shift[field] += 1
            if field == 'start':
                shift['end'] += 1
            assert place(info,shift) != placed
    count = 0
    for addr,data in unique.items():
        expected = read(node,addr,len(data))
        for p in range(len(data)):
            bad = bytearray(data)
            bad[p] ^= 1
            assert bad != expected
            count += 1
    print('text',size,'raw equal',size-diffcount,'fields',fields,'placed',size,
          'metadata',count-size,'byte controls',count,'address controls',4*len(specs))


if __name__ == '__main__':
    node = capture()
    table = resolve(body(node,0x14cc070),0x14cc070,8)
    assert table == 0x63fa3a8
    assert [node.relative()[table+p] for p in (0,32)] == list(DROPS)[:2]
    compare(node,DROPS)
