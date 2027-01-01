"""Compare the complete two-field deposit policy writer with Linux x86-64 node #115."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / 'RE-001-i3917-bridge-vote-tracker-serializers'
sys.path.insert(0, str(HERE.parent / 'RE-011-i3917-bridge-json-release'))
import release as audit

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA = 0x420ccf0
HELPERS = {0x3d4f6d0: 'write_map_len', 0x3d50270: 'write_array_len',
           0x41c6110: 'write_str', 0x4199450: 'emit_number'}
need = audit.need


def compare(row, old, image, target):
    body = bytes.fromhex(row['code'])
    need(len(body) == target.frame(VA)['range'] == 312, 'extent')
    need('HardQuorumPolicy' in row['symbol'] and 'FallibleWriter' in row['symbol'], 'writer type')
    need(not audit.difference(row['unwind'], target.frame(VA)), 'unwind')
    result = bytearray(body)
    judge = audit.Judge(image)
    refs = []
    for (off, kind, add, name, value), prior in zip(row['fields'], old['relocations'], strict=True):
        dest = int(prior['destination'], 16)
        need((off, kind, add) == (prior['offset'], prior['type'], -4), 'relocation')
        need(body[off:off+4] == bytes(4) and prior['width'] == 4, 'placeholder')
        status, _ = judge.judge(value, dest, VA)
        if kind == 4:
            helper = HELPERS[dest]
            need(body[off-1] == 0xe8 and helper in name and value[0] == 'fn', 'wrong call')
            refs.append([off, hex(dest), helper, value[2], target.frame(dest)['range'], status])
        else:
            key = {126: 'q', 199: 'i'}[off]
            need(kind == 2 and status == audit.EQUAL and value == ['bytes', key.encode().hex()], 'wrong key')
            refs.append([off, hex(dest), key, status])
        struct.pack_into('<i', result, off, dest - VA - off + add)
    need(result == target.body(VA, len(result)), 'placed bytes')
    need(body == (OLD / 'hsc_policy.o.bin').read_bytes(), 'unlinked bytes')
    return dict(refs=refs, placed=result.hex(), raw=sum(a == b for a, b in zip(body, result)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path, nargs='?')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    path = HERE / 'record.json'
    target = audit.uc.load_target()
    need(hashlib.sha256(target.data).hexdigest() == SHA, 'target digest')
    image = audit.engine.Image()
    prior = json.loads((OLD / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_263_2304)['probe']['hsc_policy']
    if args.capture:
        with gzip.open(args.capture) as stream:
            row, = json.load(stream, object_pairs_hook=_strict_object_pairs_263_2304)['found'][hex(VA)]
    else:
        need(not args.write, 'capture required')
        row = json.loads(path.read_text(), object_pairs_hook=_strict_object_pairs_263_2304)['compiled']
    result = compare(row, prior, image, target)
    doc = dict(sha256=SHA, start=hex(VA), compiled=row, result=result)
    if args.write:
        path.write_text(json.dumps(doc, indent=2) + '\n')
    expected = json.loads(path.read_text(), object_pairs_hook=_strict_object_pairs_263_2304)
    need(expected['compiled']['code'] == row['code'] and
         expected['compiled']['unwind'] == row['unwind'], 'object drift')
    need(dict(doc, compiled=expected['compiled']) == expected, 'record drift')
    print('RE-011 #3917 #115', SHA)
    print(hex(VA), 'raw', result['raw'], 'fixed 280, placed 312, unwind equal')
    for ref in result['refs']:
        print(*ref)

    def reject(bad):
        try:
            compare(bad, prior, image, target)
        except ValueError:
            return
        raise ValueError('accepted corruption')

    for off in range(312):
        code = bytearray.fromhex(row['code'])
        code[off] ^= 1
        reject(dict(row, code=code.hex()))
    for index in (0, 2, 4):
        fields = json.loads(json.dumps(row['fields']), object_pairs_hook=_strict_object_pairs_263_2304)
        if index == 2:
            fields[index][4][1] = '69'
        else:
            fields[index][3] = 'wrong'
        reject(dict(row, fields=fields))
    reject(dict(row, fields=row['fields'][:-1]))
    reject(dict(row, code=row['code'][:-2]))
    print('Rejected one flip per byte, wrong key, two wrong calls, missing relocation and truncation')


if __name__ == '__main__':
    main()
