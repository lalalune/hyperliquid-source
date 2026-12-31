"""Compare the normal HTTPS connector future and its actual outgoing edges."""
import json
from pathlib import Path
import struct
import sys
import tomllib

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-hyper-config-map')
from check import SHA, compare, digest, frames, node, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
A = 0x16d82c0
N = 2065
OLD = Path('research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness')
NEW = Path('work/tls14')


def objects(tag):
    found = {}
    for path in sorted(Path('work', tag, 'release/deps').glob('hl_hf_probe-*.hl_hf_probe.*.rcgu.o')):
        with path.open('rb') as fp:
            if fp.read(4) != b'\x7fELF':
                continue
            fp.seek(0)
            elf = ELFFile(fp)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if not sym['st_size'] or sym['st_info']['type'] != 'STT_FUNC':
                    continue
                name = sym.name
                body = 'hyper_tls..client..HttpsConnector' in name and sym['st_size'] == N
                if not body and 'tokio_native_tls..' not in name:
                    continue
                sec, data, rels = text(elf, sym)
                if body:
                    refs = list(relocations(elf, '.eh_frame'))
                    i, = [j for j, r in enumerate(refs) if r['symbol'] == sec]
                    pos = refs[i]['offset']
                    eh = elf.get_section_by_name('.eh_frame').data()
                    assert struct.unpack_from('<IB', eh, pos+4) == (N, 4)
                    assert refs[i+1]['offset'] == pos+9
                    cfi = eh[pos+13:pos-4+struct.unpack_from('<I', eh, pos-8)[0]]
                    table = elf.get_section_by_name(refs[i+1]['symbol'])
                    assert not elf.get_section_by_name('.rela'+table.name)
                    assert 'poll' not in found
                    found['poll'] = (name, data, rels, cfi, table.data())
                else:
                    found[name] = (data, rels)
    return found


def main():
    locks = []
    for base, version in [(OLD,'0.2.18'),(NEW,'0.2.14')]:
        buf = (base/'Cargo.lock').read_bytes()
        v = {p['name']: p['version'] for p in tomllib.loads(buf.decode())['package']}
        assert v['native-tls'] == version and v['openssl'] == '0.10.82'
        print(version, 'lock', digest(buf))
        locks.append(v)
    print('version changes', [(k, locks[0].get(k), locks[1].get(k)) for k in
           sorted(locks[0].keys() | locks[1].keys()) if locks[0].get(k) != locks[1].get(k)])
    assert all((OLD/f).read_bytes() == (NEW/f).read_bytes() for f in ['Cargo.toml','src/lib.rs','src/main.rs'])
    first, second = objects('t14a'), objects('t14b')
    assert first == second
    bad = objects('t18a')
    assert bad == objects('t18b')
    name, data, rels, cfi, table = first['poll']
    alt, negative, fields, _, _ = bad['poll']
    frame = frames[A]
    assert frame['end'] == A+N and slots[0x640a638] == A
    raw = read(A, N, '.text')
    result = compare(data, raw, rels)
    control = compare(negative, raw, fields)
    diff = control['non_relocation_difference_offsets']
    assert result['relocation_qualified'] and diff == [567,578,1112,1216,1311]
    assert [i for i in range(N) if data[i] != negative[i]] == diff
    for wrong in (read(A+1,N,'.text'), bytes([raw[0]^1])+raw[1:]):
        assert not compare(data, wrong, rels)['relocation_qualified']
    fde = frame['fde']
    eh = read(fde, int.from_bytes(read(fde,4),'little')+4, '.eh_frame')
    assert eh[16] == 4 and eh[21:].rstrip(b'\0') == cfi.rstrip(b'\0')
    assert read(frame['lsda'], len(table)) == table
    print(SHA, hex(A), hex(A+N), 'raw', result['raw_equal_bytes'], 'fixed', result['non_relocation_bytes'],
          'fields',len(rels),'LSDA',len(table),'control',[(i,negative[i],data[i]) for i in diff])
    for needle in [b'expected PKCS#8 PEM',b'at least one certificate must be provided to create an identity',b'ALPN too long']:
        print(needle, node.count(needle))
    helpers = {}
    for r in rels:
        i, sym = r['offset'], r['symbol']
        assert r['kind'] in (2,4,9) and data[i:i+4] == bytes(4)
        b = A+i+struct.unpack_from('<i', raw, i)[0]-r['addend']
        r['base'] = hex(b)
        if r['kind'] == 9 and b in slots:
            r['relative'] = hex(slots[b])
        if i in (1585,1598):
            assert b == 0x640a6d8 and read(slots[b],36) == b'z_forks/hyper-tls-fork/src/client.rs'
            assert struct.unpack('<QII',read(b+8,16)) == (36,127,19)
        if b not in frames:
            continue
        r['callee_end'] = frames[b]['end']
        key = sym.removeprefix('.text.')
        if key not in first or b in helpers:
            continue
        other, mask = first[key]
        n = frames[b]['end']-b
        target = read(b,n,'.text')
        comp = compare(other,target,mask) if n == len(other) else {}
        helpers[b] = dict(symbol=key, target_sha256=digest(target), source_sha256=digest(other),
                          source_size=len(other),target_size=n,relocations=mask,comparison=comp)
        print('helper',hex(b),len(other),n,comp.get('relocation_qualified'))
    assert {a for a,h in helpers.items() if h['comparison'].get('relocation_qualified')} == {
        0x16e06c0,0x16dced0,0x16db1b0,0x16dcd00}
    assert {0x16fcf20,0x1706070} <= helpers.keys()
    record = dict(start=A,end=A+N,symbol=name,frame=frame,object_cfi=cfi.hex(),target_cfi=eh[21:].hex(),
                  lsda=table.hex(),target_body_sha256=digest(raw),source_body_sha256=digest(data),
                  source_offset=0,relocations=rels,helpers=helpers,control=dict(symbol=alt,
                  source_sha256=digest(negative),relocations=fields,**control),**result)
    doc = dict(target_sha256=SHA,records=[record])
    for path, buf in [(HERE/'records.json',(json.dumps(doc,indent=1, sort_keys=True)+'\n').encode()),(HERE/'bodies.bin',data)]:
        if sys.argv[1:] == ['--write']:
            path.write_bytes(buf)
        else:
            assert not sys.argv[1:] and path.read_bytes() == buf


if __name__ == '__main__':
    main()
