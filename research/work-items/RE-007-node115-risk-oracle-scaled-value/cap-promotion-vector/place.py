"""Predict the two cap promotion Vec collectors from distinct Rust row sizes."""
import importlib.util
import json
import struct
import sys
from hashlib import sha256
from pathlib import Path


def load(name):
    path = Path(__file__).resolve().parents[2] / ('RE-001-node115-' + name)
    spec = importlib.util.spec_from_file_location(name, path / 'rebuild.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha(data):
    return sha256(data).hexdigest()


def extract(module, build, starts):
    index = json.loads((module.HERE / 'records.json').read_bytes())
    assert index['target_sha256'] == module.insert.SHA
    obj = module.functions(Path(build))
    for start in starts:
        rec, = [r for r in index['records'] if r['start'] == start]
        fn = index['functions'][rec['function']]
        entry = obj[fn['symbol']]
        code, rel, table = getattr(module, 'rows', module).describe(entry)
        assert code == entry[0] and sha(code) == rec['source_body_sha256']
        assert rel == fn['relocations'] and table.hex() == fn['exception_table']
        print('Rust', hex(start), fn['symbol'], sha(code), len(code), rel, table.hex())
        yield code, rel, table


def predict(start, code, rel, bindings):
    out = bytearray(code)
    for row in rel:
        off, symbol = row['offset'], row['symbol']
        indirect = row['kind'] == 9
        assert row['kind'] in (4, 9) and row['addend'] == -4
        assert (code[off-2:off] == b'\xff\x15' if indirect else code[off-1] == 232)
        assert out[off:off+4] == bytes(4)
        struct.pack_into('<i', out, off, bindings[symbol] - start - off - 4)
    return out


def main():
    units = load('alloc-unit-split')
    rows = load('alt-l1map-rows')
    target = rows.insert.Target()
    print('RE-007 #3916 node115', rows.insert.SHA)
    cases = [(units, sys.argv[1], 0x2344480, 0x23b0ae0, 0x2370d80),
             (rows, sys.argv[2], 0x5b6fe00, 0x5168930, 0x5b85a00)]
    for insert, collector in [(0x2dbefa0, 0x23b0ae0), (0x4dd3d10, 0x5168930)]:
        body = target.body(insert)
        gate = body[398:425]
        assert gate.hex() == "4885c00f95c1488b73184883fe40400f93c74084f90f848a000000"
        assert body[478] == 232 and insert+483+struct.unpack_from('<i', body, 479)[0] == collector
        print('unsigned vacancy threshold', gate[13], hex(insert+398), gate.hex(),
              'taken skips to', hex(insert+425+struct.unpack_from('<i', gate, 23)[0]),
              'fallthrough call', body[478:483].hex(), hex(collector))
    bindings = {}
    pending = []
    for module, build, witness, caller, start in cases:
        peer, source = extract(module, build, [witness, start])
        _, refs = module.compare(target, witness, *peer)
        print('witness', hex(witness), refs)
        local = {}
        for field, ref in zip(peer[1], refs, strict=True):
            place = int(ref.get('slot', ref['destination']), 16)
            assert local.setdefault(field['symbol'], place) == place
        assert len(local) == 4 and (not bindings or bindings == local)
        bindings = local
        call = target.body(caller)[41:46]
        assert call[0] == 232 and caller+46+struct.unpack('<i', call[1:])[0] == start
        print('xref', hex(caller+41), call.hex(), hex(start))
        pending.append((start, source))
    for start, (code, rel, table) in pending:
        assert len(rel) == 5 and len(table) > 0
        placed = predict(start, code, rel, bindings)
        print('prediction', hex(start), sha(placed), placed.hex())
        body, refs = rows.compare(target, start, code, rel, table)
        assert placed == body
        print('match', hex(start), hex(start+len(body)), sha(body), refs)
        diff = [i for i,b in enumerate(body) if b != code[i]]
        print('before', len(code)-len(diff), diff, 'after', len(body), [])
        for sym in sorted(bindings):
            bad = dict(bindings)
            bad[sym] += 8
            trial = predict(start, code, rel, bad)
            changed = [i for i,b in enumerate(body) if b != trial[i]]
            assert changed and all(trial[r['offset']:r['offset']+4] != body[r['offset']:r['offset']+4]
                                   for r in rel if r['symbol'] == sym)
            print('reject binding', sym, changed)
        for at in [0, len(table)-1]:
            wrong = bytearray(table)
            wrong[at] ^= 1
            try:
                rows.compare(target, start, code, rel, wrong)
            except ValueError as error:
                assert 'exception table' in str(error)
                print('reject LSDA', at, error)
            else:
                raise AssertionError('changed exception data accepted')


if __name__ == '__main__':
    main()
