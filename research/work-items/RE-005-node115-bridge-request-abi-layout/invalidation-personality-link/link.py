"""Trace bridge FDE -> CIE -> indirect Rust personality, offline."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       'RE-009-i3923-bridge-message-token-fold-115'))
import verify as v

t = v.Target()
print(v.TARGET_SHA)
frames = {f['start']: f for f in v.eh_frame_records(t.data)[1]}
fold, vector, token = 0x3d3a240, 0x3d93f40, 0x3d8fae0
cie = frames[0x3da7c40]['cie']
for va in (0x3da7c40, fold, vector, token):
    f = frames[va]
    ptr = f['fde'] + 4
    raw = t.at(ptr, 4)[1]
    assert ptr - int.from_bytes(raw, 'little') == cie == f['cie']
    print('FDE', hex(va), hex(f['end']), hex(f['fde']), raw.hex(), 'CIE', hex(cie))
for pc, dest in [(0x3da7cf4, fold), (0x3da7d24, vector), (0x3d93f6d, token)]:
    code = t.at(pc, 5)[1]
    assert code[0] == 232 and t.operand(pc+1) == dest
    print('call', hex(pc), code.hex(), hex(dest))

# Independent entry attribution from RE-012-unwind-personality-inputs-115.
entry = 0x5cad7b0
rela, = [s for s in t.secs if s['name'] == '.rela.dyn']
data = t.at(rela['address'], rela['size'])[1]
slot, = [a for a, k, x in struct.iter_unpack('<QQq', data) if k == 8 and x == entry]
assert t.at(slot, 8) == ('.data', bytes(8))
assert sum(a == slot for a, _, _ in struct.iter_unpack('<QQq', data)) == 1
print('RELATIVE', hex(slot), struct.pack('<QQq', slot, 8, entry).hex(), hex(entry))


def check(root):
    deps = Path(root, 'release/deps')
    (body, rels), = [(b, r) for obj in sorted(deps.glob('bridge_hashes_probe.std-*.rcgu.o'))
                      for n, b, r in v.functions(obj) if n == 'rust_eh_personality']
    target = t.body(entry)
    assert len(body) == len(target) == 1439
    fields = set()
    for r in rels:
        assert r['kind'] in (2, 9) and r['width'] == 4
        fields.update(range(r['offset'], r['offset']+4))
        print('personality RELA', r['offset'], r['kind'], r['addend'], r['symbol'])
    diff = {i for i, (x,y) in enumerate(zip(body, target)) if x != y}
    print('personality', body.hex(), target.hex(), 'differences', sorted(diff))
    assert diff <= fields and len(fields) == 52
    bad = bytearray(body)
    bad[0] ^= 1
    assert {i for i,(x,y) in enumerate(zip(bad,target)) if x != y} - fields == {0}
    print("raw personality equal", len(body)-len(diff), "outside RELA 1387/1387, opcode mutation rejected")
    found = {}
    for obj in sorted(deps.glob('bridge_hashes_probe.bridge_hashes_probe.*.rcgu.o')):
        b = obj.read_bytes()
        secs = v.sections(b)
        tables = {s['name']: b[s['offset']:s['offset']+s['size']] for s in secs}
        syms = list(struct.iter_unpack('<IBBHQQ', tables['.symtab']))

        def refs(section):
            for off, info, add in struct.iter_unpack('<QQq', tables['.rela'+section]):
                idx, _, _, sec, value, _ = syms[info >> 32]
                name = tables['.strtab'][idx:].split(b'\0', 1)[0].decode()
                yield off, info & 0xffffffff, add+value, name, secs[sec]['name']

        frame = tables['.eh_frame']
        refname = 'DW.ref.rust_eh_personality'
        refsec = '.data.' + refname
        assert tables[refsec] == bytes(8)
        assert list(refs(refsec)) == [(0, 1, 0, 'rust_eh_personality', '')]
        links = list(refs('.eh_frame'))
        for name, code, _ in v.functions(obj):
            if '4fold' in name and 'v_from' in name:
                va = fold
            elif 'drop_in_place' in name and 'Token' in name:
                va = vector if 'Vec' in name else token
            else:
                continue
            assert va not in found and len(code) == len(t.body(va))
            field, = [o for o,k,a,_,s in links if s == '.text.'+name and (k,a)==(2,0)]
            ptr = field-4
            start = ptr - struct.unpack_from('<I', frame, ptr)[0]
            assert (start+19, 2, 0, refname, refsec) in links
            raw = frame[start:start+32]
            assert raw[:8] == struct.pack('<II', 28, 0) and raw[18:23] == b'\x9b'+bytes(4)
            placed = bytearray(raw)
            struct.pack_into('<i', placed, 19, slot-cie-19)
            assert t.at(cie, 32) == ('.eh_frame', placed)
            print(hex(va), 'object FDE', hex(field-8), 'CIE', hex(start),
                  raw.hex(), 'PC32 +19', placed.hex(), 'raw equal',
                  sum(x == y for x,y in zip(raw,placed)), 'placed 32/32')
            for offset in (18, 19, 23):
                bad = placed.copy()
                bad[offset] ^= 1
                assert bad != t.at(cie, 32)[1]
            assert cie+19+struct.unpack_from("<i", placed, 19)[0] == slot
            bad = placed.copy()
            struct.pack_into("<i", bad, 19, slot+8-cie-19)
            assert bad != t.at(cie, 32)[1]
            found[va] = raw
    assert set(found) == {fold, vector, token}
    return found, body


first, second = map(check, sys.argv[1:])
assert first == second
print('two builds agree, one shared CIE, encoding and displacement mutations rejected')
