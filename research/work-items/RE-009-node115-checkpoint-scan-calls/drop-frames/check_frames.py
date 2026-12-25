"""RE-009. Compare compiler exception records for six checkpoint error releases."""
import json
from pathlib import Path
import struct
import sys

family = Path(__file__).resolve().parents[1]
items = family.parent
sys.path[:0] = [str(family/'vector-unwind'), str(items/'RE-009-node115-db-shard-guards')]
from compare import body, capture, digest, read, resolve, call
from verify import Object
from fde_extents import eh_frame_records


def u32(b, p):
    return struct.unpack_from('<I', b, p)[0]


def objects(directory, wanted):
    result = {}
    for path in sorted(Path(directory).glob('*/*.rcgu.o')):
        obj = Object(path.read_bytes())
        for sec, (name, raw, rels) in obj.functions.items():
            key = digest(raw)
            if key not in wanted:
                continue
            va = wanted[key]
            assert va not in result and path.parent.name == ('4' if va < 0x4000000 else '2')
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
            result[va] = (name,raw,rels,record(cie),record(start),obj.data[table])
    assert set(result) == set(wanted.values())
    return result


def place(info, f):
    _,_,_,cie,fde,lsda = info
    c, b = bytearray(cie), bytearray(fde)
    assert len(c) == 32 and c[19:23] == b'\0'*4
    assert b[8:12] == b[17:21] == b'\0'*4 and b[16] == 4
    assert u32(b,12) == f['end']-f['start']
    struct.pack_into('<i',c,19,0x64efa28-f['cie']-19)
    struct.pack_into('<I',b,4,f['fde']+4-f['cie'])
    struct.pack_into('<i',b,8,f['start']-f['fde']-8)
    struct.pack_into('<i',b,17,f['lsda']-f['fde']-17)
    return bytes(c),bytes(b),lsda


def check_landing(va, table, code):
    # Each of these tables has two ULEB128 rows and no action chain.
    assert table[:3] == b'\xff\xff\x01'
    values = iter(table[4:4+table[3]])
    def number():
        first = next(values)
        if first < 128:
            return first
        second = next(values)
        assert second < 128
        return (first & 127) + (second << 7)
    lo, size, pad, action, tail, count, zero, last = [number() for _ in range(8)]
    assert next(values,None) is None and not (action or zero or last)
    assert lo+size == tail and tail+count == len(code)
    assert code[pad:pad+3] == bytes.fromhex('4989c6')
    if va < 0x4000000:
        assert code[tail-6:tail-4] == b'\xff\x15'
        assert resolve(code,va,tail-4) == 0x64df6b8
    else:
        assert size == 5 and code[lo] == 0xe8 and resolve(code,va,lo+1) == 0x582ae20
    assert code[-5] == 0xe8 and resolve(code,va,len(code)-4) == 0x63f0a50
    print('protected',hex(va+lo),hex(va+tail),'landing',hex(va+pad),'resume',hex(va+len(code)-5))


def main():
    print('Python',sys.version.split()[0])
    node = capture()
    rel = node.relative()
    assert rel[0x64efa28] == 0x5cad7b0
    assert rel[0x64df6b8] == 0x1680e80
    print('personality slot 0x64efa28 -> 0x5cad7b0')
    for msg,ctor,table,targets in [
            (0x2a02000,0x2a020b0,0x6444bb8,(0x29e1900,0x2a01a40,0x2a01ee0)),
            (0x4ece230,0x4ece2a0,0x649e478,(0x4e4e1f0,0x4ecddc0,0x4ece1a0))]:
        call(node,msg+65,ctor)
        assert resolve(body(node,ctor),ctor,8) == table
        call(node,ctor+148,targets[0])
        assert (rel[table],rel[table+32]) == targets[1:]
        print(hex(table),hex(rel[table]),hex(rel[table+32]))
    foundation = items/'RE-002-node115-hashbrown-anyhow-message-drops/records.json'
    scan = items/'RE-009-node115-checkpoint-scan-errors/delegated-cleanup/offline.log'
    wanted = {r['source_body_sha256']:r['start']
              for r in json.loads(foundation.read_text())['records'] if r['receiver']=='String'}
    wanted.update({r['source_sha256']:r['start'] for r in json.loads(scan.read_text().splitlines()[-1])})
    assert len(wanted) == 6
    built = objects(sys.argv[1], wanted)
    assert built == objects(sys.argv[2], wanted)
    frames = {f['start']:f for f in eh_frame_records(node.blob,node.sections)[1]
              if f['start'] in built}
    unique = {}
    for va, info in sorted(built.items()):
        name,raw,rels,*source = info
        target = body(node,va)
        mask = set()
        for p,k,a in rels:
            assert k in (2,4,9) and a == -4 and p+4 <= len(raw)
            mask.update(range(p,p+4))
        assert len(raw) == len(target) and len(mask) == 4*len(rels)
        diff = {p for p,b in enumerate(raw) if b != target[p]}
        assert diff <= mask
        print(hex(va),name,digest(raw),digest(target),len(raw),rels,sorted(diff))
        frame = frames[va]
        placed = place(info,frame)
        check_landing(va,placed[2],target)
        for tag,orig,data in zip(('cie','fde','lsda'),source,placed,strict=True):
            addr = frame[tag]
            actual = read(node,addr,len(data))
            assert actual == data
            print(tag,hex(addr),orig.hex(),actual.hex())
            if addr in unique:
                assert tag == 'cie' and unique[addr] == (tag,data)
            unique[addr] = (tag,data)
        for key in ('cie','fde','lsda','start'):
            altered = dict(frame)
            altered[key] += 1
            if key == 'start':
                altered['end'] += 1
            assert place(info,altered) != placed
    assert len(unique) == 13
    for tag in ('cie','fde','lsda'):
        total = 0
        for addr,(kind,data) in unique.items():
            if kind != tag:
                continue
            for p in range(len(data)):
                damaged = bytearray(data)
                damaged[p] ^= 1
                assert damaged != read(node,addr,len(data))
            total += len(data)
        print(tag,total,'bytes matched after placement, mutations rejected',total)
    print('24 shifted location controls rejected')


if __name__ == '__main__':
    main()
