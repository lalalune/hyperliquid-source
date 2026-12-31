"""Resolve #115 signature relocations from pairs of different surrounding serializers."""
import argparse
import json
import struct
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ALT = HERE.with_name('RE-010-alt-action-serializers')
OLD = HERE.with_name('RE-005-i3912-signature-rmp-callees')
sys.path.insert(0, str(OLD))
from signature_replay import ENTRIES, SHA, TARGET, model, need, sha
from byte_progress import compare

SIZE = 389
HELD = (*ENTRIES.values(), 0x2dd2be0)
WRITERS = ('write_map_len', 'write_array_len', 'write_str', 'write_uint')
ROLES = (*WRITERS, 'U256', 'r', 's', 'v')


def outside(start, end):
    return all(end <= a or start >= a+SIZE for a in HELD)


def references(row):
    syms = [ref[1] for ref in row['refers'] if ref and ref[0] == 'symbol']
    rmp = all(any(s.startswith('_ZN3rmp6encode') and s.endswith(op) for s in syms)
              for op in WRITERS[:2])
    for rel, ref in zip(row['relocations'], row['refers'], strict=True):
        if not ref:
            continue
        symbol = ref[1]
        if ref[0] == 'bytes' and symbol in ('72', '73', '76'):
            yield bytes.fromhex(symbol).decode(), rel
        elif ref[0] == 'symbol' and rmp:
            if 'U256$u20$as' in symbol and '9serialize' in symbol:
                yield 'U256', rel
            elif symbol.startswith('_ZN3rmp6encode'):
                for role in WRITERS:
                    if symbol.endswith(role):
                        yield role, rel


def choose(start, rows):
    # Rank by function start only, before looking at any witness instructions.
    chosen = {role: [] for role in ROLES}
    for r in sorted(rows, key=lambda r: (abs(r['start']-start), r['start'])):
        if not outside(r['start'], r['end']) or 'Signature$GT$' in r['symbol']:
            continue
        for role, rel in references(r):
            refs = chosen[role]
            if len(refs) < 2 and all(r['start'] != x['start'] for x, _ in refs):
                refs.append((r, rel))
        if all(len(v) == 2 for v in chosen.values()):
            return chosen
    raise ValueError('missing peer pair')


def witnesses(image, chosen, archive):
    checked = {}
    result = {}
    for role, pair in chosen.items():
        sites = []
        for row, rel in pair:
            start, end = row['start'], row['end']
            need(outside(start, end) and image.exact_fde(start) == (start, end), 'peer overlap or extent')
            if start not in checked:
                size = end-start
                i, j = image.offset(start), row['source_offset']
                code, built = image.blob[i:i+size], archive[j:j+size]
                need(sha(built) == row['source_body_sha256'] and
                     compare(built, code, row['relocations'])['relocation_qualified'], 'outside peer')
                checked[start] = code
            code = checked[start]
            off = rel['offset']
            need((rel['width'], rel['kind'], rel['addend']) == (4, 2 if len(role)==1 else 4, -4),
                 'peer relocation kind')
            target = start+off+4+struct.unpack_from('<i', code, off)[0]
            if len(role) == 1:
                ro = image.named['.rodata']
                need(ro['address'] <= target < ro['address']+ro['size'] and
                     image.blob[image.offset(target)] == ord(role), 'key binding')
            else:
                need(code[off-1] == 0xe8, 'direct call')
                image.exact_fde(target)
            sites.append(dict(start=start, end=end, symbol=row['symbol'], offset=off,
                              destination=target, body_sha256=sha(code)))
        result[role] = sites
    return result


def place(start, body, fields, sites):
    need(len(body) == SIZE and len(fields) == 11 and
         {f['role'] for f in fields} == set(ROLES), 'serializer shape')
    used = set()
    out = bytearray(body)
    for field in fields:
        off, role = field['offset'], field['role']
        a, b = sites[role]
        need(a['start'] != b['start'] and a['destination'] == b['destination'],
             'peer disagreement for '+role)
        span = set(range(off, off+4))
        need(0 <= off <= SIZE-4 and not used & span and
             field['kind'] == (2 if len(role)==1 else 4), 'invalid field')
        used |= span
        # The selected address denotes the final callee or literal itself.
        struct.pack_into('<i', out, off, a['destination']-(start+off+4))
    return bytes(out)


def predict(image):
    compiler = json.loads((HERE/'compiler.json').read_bytes())
    data = json.loads((ALT/'comparison.json').read_bytes())
    need(data['target_sha256'] == SHA, 'peer archive digest')
    archive = (ALT/'bodies.bin').read_bytes()
    results = {}
    for kind, start in ENTRIES.items():
        body = bytes.fromhex((OLD/(kind+'.hex')).read_text())
        spec = compiler[kind]
        need(sha(body) == spec['body_sha256'] and kind+'..Signature' in spec['symbol'], 'source')
        sites = witnesses(image, choose(start, data['records']), archive)
        results[kind] = (body, place(start, body, spec['fields'], sites), sites, spec['fields'])
    return results


def withheld(image, fill):
    buf = bytearray(image.blob)
    for start in HELD:
        need(image.exact_fde(start) == (start, start+SIZE), 'held extent')
        offset = image.offset(start)
        buf[offset:offset+SIZE] = bytes([fill])*SIZE
    return model.Image(bytes(buf))


def analyze(image):
    # No observed Signature instruction or prior target edge is available to prediction.
    predictions = predict(withheld(image, 0))
    need(predictions == predict(withheld(image, 255)), 'sensitive to held instructions')
    rows = {}
    for kind, (raw, placed, sites, fields) in predictions.items():
        start = ENTRIES[kind]
        i = image.offset(start)
        actual = image.blob[i:i+SIZE]
        need(placed == actual, 'wrong placement '+kind)
        failures = []
        for f in fields:
            off = f['offset']
            bad = bytearray(placed)
            struct.pack_into('<i', bad, off, struct.unpack_from('<i', placed, off)[0]+8)
            need(bytes(bad) != actual, 'undetected field change')
            failures.append(off)
        rows[kind] = dict(start=start, end=start+SIZE, source_sha256=sha(raw), peers=sites,
                          before=compare(raw, actual, []), after=compare(placed, actual, []),
                          rejected_shifts=failures, placed_sha256=sha(placed))
    return (dict(target_sha256=SHA, excluded=list(HELD), writers=rows),
            {kind: result[1] for kind, result in predictions.items()})


def verify(write=False):
    result, bodies = analyze(model.load_image(TARGET, SHA))
    files = {'placements.json': json.dumps(result, indent=2, sort_keys=True)+'\n'}
    for k, value in bodies.items():
        files[k+'.hex'] = value.hex()+'\n'
    for path, content in files.items():
        if write:
            (HERE/path).write_text(content)
        need((HERE/path).read_text() == content, 'stale '+path)
    for row in result['writers'].values():
        print(hex(row['start']), row['before']['raw_equal_bytes'], '->',
              row['after']['raw_equal_bytes'], 'raw bytes, shifted fields rejected',
              len(row['rejected_shifts']), row['placed_sha256'])
    print('held-out fills 00 and ff agreed for', SHA)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    verify(parser.parse_args().write)
