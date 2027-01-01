"""Re-place the #115 pretty {destination, usd} writer from the earlier map."""
import argparse
from copy import deepcopy
import gzip
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'RE-001-node115-list-writers'
sys.path.insert(0, str(HERE.parent / 'RE-011-i3917-bridge-json-release'))
import release as audit

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



VA = 0x5afebd0
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
need = audit.need


def check(row, prior, image, target):
    body = bytes.fromhex(row['code'])
    need('7UsdMove' in row['symbol'] and '15PrettyFormatter' in row['symbol'], 'type')
    need(len(body) == target.frame(VA)['range'] == 402, 'range')
    need(not audit.difference(row['unwind'], target.frame(VA)), 'unwind')
    output = bytearray(body)
    judge = audit.Judge(image)
    observations = []
    for field, old, ref in zip(row['fields'], prior['relocations'], prior['references'], strict=True):
        off, kind, add, name, compiled = field
        dest = ref['destination']
        need((off, kind, add) == (old['offset'], old['kind'], -4) and ref['offset'] == off, 'field')
        need(kind in (2, 4, 9) and old['width'] == 4 and body[off:off+4] == bytes(4), 'placeholder')
        if kind == 9:
            need(image.got[dest] == ref['target'], 'GOT endpoint')
        verdict, note = judge.judge(compiled, dest, VA)
        if off == 228:
            need(verdict == audit.BODY and 'serialize_entry' in name, 'unexpected helper result')
        else:
            need(verdict == audit.EQUAL, f'{off}: {note}')
        if ref['kind'] == 'location':
            need(list(judge.location(dest)) == ref['target'] and note.startswith('location '), 'Location')
        observations.append([off, hex(dest), verdict, note if ref['kind'] == 'location' else ''])
        struct.pack_into('<i', output, off, dest - VA - off + add)
    need(output == target.body(VA, 402), 'different placed bytes')
    need(sha256(body).hexdigest() == prior['source_body_sha256'], 'pre-link digest')
    need(sha256(output).hexdigest() == prior['target_body_sha256'], 'placed digest')
    return dict(fields=observations, raw=sum(a == b for a, b in zip(body, output)),
                placed=output.hex(), sha256=sha256(output).hexdigest())


def stable(row):
    """Ignore only text labels tied to the build directory and crate disambiguators."""
    row = deepcopy(row)
    del row['object']

    def rust(symbol):
        base = symbol.split('.llvm.')[0]
        pretty = subprocess.check_output(['c++filt', '-s', 'rust', '-i', base], text=True).strip()
        need(base != pretty, 'unrecognized function symbol')
        return pretty

    row['symbol'] = rust(row['symbol'])
    for field in row['fields']:
        ref = field[4]
        if ref[0] == 'fn':
            field[3] = rust(field[3])
            ref[1] = rust(ref[1])
        else:
            need(ref[0] in ('bytes', 'obj'), 'unexpected operand')
            field[3] = None
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path, nargs='?')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    path = HERE / 'record.json'
    target = audit.uc.load_target()
    need(sha256(target.data).hexdigest() == SHA, 'target')
    image = audit.engine.Image()
    prior, = [r for r in json.loads((PRIOR / 'census.json').read_text(), object_pairs_hook=_strict_object_pairs_263_2304)['records'] if r['start'] == VA]
    lock = (PRIOR / 'fields/Cargo.lock').read_text()
    need(lock.replace('name = "serde_json"\nversion = "1.0.154"',
                      'name = "serde_json"\nversion = "1.0.152"') == (HERE / 'used.lock').read_text(), 'lock')
    if args.capture:
        with gzip.open(args.capture) as stream:
            row, = json.load(stream, object_pairs_hook=_strict_object_pairs_263_2304)['found'][hex(VA)]
    else:
        need(not args.write, 'capture required')
        row = json.loads(path.read_text(), object_pairs_hook=_strict_object_pairs_263_2304)['compiled']
    result = check(row, prior, image, target)
    doc = dict(target=SHA, start=hex(VA), compiled=row, result=result)
    if args.write:
        path.write_text(json.dumps(doc, indent=2) + '\n')
    expected = json.loads(path.read_text(), object_pairs_hook=_strict_object_pairs_263_2304)
    need(stable(row) == stable(expected['compiled']), 'objects changed')
    need(dict(doc, compiled=expected['compiled']) == expected, 'record changed')
    print('RE-011 #3917 #115', SHA)
    print(hex(VA), result['raw'], 'raw equal, 350 outside 13 fields, 402 placed, unwind equal', result['sha256'])
    for off, va, verdict, note in result['fields']:
        print(off, va, verdict, note or '-')
    # Check the independent evidence, including positions that cannot be
    # distinguished by a comparison of the writer's instruction bytes.
    def refuse(bad):
        try:
            check(bad, prior, image, target)
        except ValueError:
            return
        raise ValueError('accepted damage')

    for off in range(402):
        bad = bytearray.fromhex(row['code'])
        bad[off] ^= 1
        refuse(dict(row, code=bad.hex()))
    for index in (8, 11):
        bad = deepcopy(row)
        location = bad['fields'][index][4]
        data = bytearray.fromhex(location[1])
        data[16] ^= 1
        location[1] = data.hex()
        refuse(bad)
    refuse(dict(row, fields=row['fields'][:-1]))
    refuse(dict(row, code=row['code'][:-2]))
    print('Rejected all 402 single-byte corruptions, both changed lines, missing field and truncation')


if __name__ == '__main__':
    main()
