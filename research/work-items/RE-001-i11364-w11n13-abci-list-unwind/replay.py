#!/usr/bin/env python3
"""MIT. Static ABCI family unwind replay; run from repository root without arguments."""
import copy
import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u


def check(value, message):
    if not value:
        raise ValueError(message)


def rejected(fn):
    try:
        fn()
    except (ValueError, IndexError, KeyError, struct.error):
        return
    raise ValueError('corruption accepted')


def serial(record):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in record.items()}


def load(path):
    spec = importlib.util.spec_from_file_location('list_family', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def operands(fields, expected, size):
    check(len(fields) == len(expected), 'relocation population')
    end = 0
    for f, expected_f in zip(fields, expected):
        check(f == expected_f, 'relocation identity')
        check(f['kind'] in (2, 4, 9) and f['addend'] == -4, 'relocation kind/addend')
        check(end <= f['offset'] <= size - 4, 'relocation bounds/overlap')
        end = f['offset'] + 4


def main():
    for line in (HERE / 'inputs.sha256').read_text(encoding="utf-8").splitlines():
        digest, name = line.split('  ', 1)
        check(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, 'input hash: ' + name)
    original = HERE.parent / 'RE-009-i3923-abci-root-lists-wave2-115'
    check((HERE / 'lists.rs').read_bytes() == (original / 'lists.rs').read_bytes(), 'licensed source drift')
    source = json.loads((original / 'records.json').read_bytes())
    check(source['target_sha256'] == u.SHA256, 'source target')
    done = {int(r['start'], 16) for r in csv.DictReader(
        (HERE.parent / 'RE-002-node115-unwind-comparison/results.tsv').open(), delimiter='\t')}
    check(not done.intersection(r['start'] for r in source['records']), 'already covered in bulk input')
    for build in ('a', 'b'):
        subprocess.run(['bash', str(HERE / 'build.sh'), str(HERE / '.build' / build)], check=True)
    subprocess.run([str(HERE / '.build/a/large-test')], check=True)
    family = load(original / 'replay.py')
    models = family.compiled(HERE / '.build/a')
    check(models == family.compiled(HERE / '.build/b') == source['models'], 'rebuild model drift')
    target = u.load_target()
    image, groups = family.lists.visitors.Image(), family.lists.helpers()
    symbols = {}
    for path in sorted((HERE / '.build/a/large/objects').glob('*.o')):
        obj = u.Object(path.read_bytes())
        for names, sec, offset, size in obj.functions():
            for name in names:
                if name.startswith('root_'):
                    check(name not in symbols, 'duplicate symbol')
                    symbols[name] = (path, obj, sec, offset, size)
    results, controls = [], {'code_byte': 0, 'operand': 0, 'lsda_truncation': 0, 'record_field': 0}
    for row in source['records']:
        start, end = row['start'], row['end']
        symbol = 'root_' + str(row['model'])
        path, obj, sec, offset, size = symbols[symbol]
        model = models[row['model']]
        want, have = target.frame(start), obj.frame(sec, offset)
        check(target.fdes[start]['end'] == end and size == end-start, 'complete FDE extent')
        code = target.body(start, size)
        body, fields = obj.body(sec, offset, size)
        check(fields == tuple((f['offset'], 4) for f in model['fields']), 'exact relocation fields')
        operands(model['fields'], source['models'][row['model']]['fields'], size)
        for key, value in (('kind', 1), ('addend', 0), ('offset', -1), ('offset', size-3)):
            bad_fields = copy.deepcopy(model['fields']); bad_fields[0][key] = value
            rejected(lambda: operands(bad_fields, model['fields'], size))
        rejected(lambda: operands(model['fields'][:-1], model['fields'], size))
        rejected(lambda: operands(list(reversed(model['fields'])), model['fields'], size))
        check(u.same_code(body, fields, code), 'code differs')
        def bound(candidate):
            edges = family.lists.match(model, candidate, start, image, groups)
            check(edges == row['edges'], 'exact edge destination differs')
        bound(code)
        masked = {at+i for at, width in fields for i in range(width)}
        for i in range(size):
            if i not in masked:
                bad = bytearray(code); bad[i] ^= 1
                check(not u.same_code(body, fields, bad), 'nonoperand byte accepted')
                controls['code_byte'] += 1
        for at, width in fields:
            for i in range(width):
                bad = bytearray(code); bad[at+i] ^= 1
                check(u.same_code(body, fields, bad), 'masked operand not isolated')
                rejected(lambda: bound(bad)); controls['operand'] += 1
        result = u.cause(have, want)
        check(result in ('equal', 'padding'), 'unwind mismatch')
        if result == 'padding':
            section, _, record_end, _, _ = obj._sites[sec, offset]
            check(record_end == len(obj.section(section)), 'padding function is not last FDE')
            check(have['cfa'] == want['cfa'] + bytes(4), 'unexpected padding direction/size')
        check(have['lsda'] == want['lsda'] and have['types'] == want['types'], 'LSDA mismatch')
        for field in u.FIELDS:
            bad = copy.deepcopy(have)
            bad[field] = b'corrupt' if isinstance(have[field], bytes) else 'corrupt'
            check(field in u.differences(bad, want), 'record corruption accepted')
            controls['record_field'] += 1
        raw = want['lsda']
        check(raw is not None, 'expected exception table')
        for n in range(len(raw)):
            rejected(lambda: u.parse_lsda(raw[:n], 0, n, lambda a,b: None))
            controls['lsda_truncation'] += 1
        for at, value in ((0, 0), (1, 0), (2, 0)):
            bad = bytearray(raw); bad[at] = value
            rejected(lambda: u.parse_lsda(bad, 0, len(bad), lambda a,b: None))
        results.append(dict(start=hex(start), end=hex(end), symbol=symbol,
            object=path.name, object_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
            code_sha256=hashlib.sha256(code).hexdigest(), fields=fields, edges=row['edges'],
            result=result, compiled=serial(have), target=serial(want)))
        print(hex(start), symbol, 'code and exact edges pass;', result, 'LSDA', raw.hex())
    # Fixed-size, ULEB, SLEB and block truncations, unsupported opcode; zero operands are not padding.
    for tail in (b'\x00\x02', b'\x00\x03\x00', b'\x00\x04\x00\x00\x00',
                 b'\x00\x05\x80', b'\x00\x13\x80', b'\x00\x0f\x04\x00', b'\x00\x17'):
        rejected(lambda: u.program_end(tail))
    check(u.program_end(b'\x00\x04\x00\x00\x00\x00') == 6, 'advance_loc4 operand zeros')
    check(u.program_end(b'\x00\x0f\x02\x00\x00') == 5, 'block operand zeros')
    check(u.trimmed(b'\x00\x04\x00\x00\x00\x00') == b'\x00\x04\x00\x00\x00\x00', 'trimmed operand')
    rejected(lambda: u.action_chain(b'\x00\x7f', 0, 2, 1))
    rejected(lambda: u.action_chain(b'\x00\x01', 0, 2, 1))
    print('controls', json.dumps(controls, sort_keys=True), 'CFA malformed=7 action malformed=2')
    output = json.loads(json.dumps(dict(target_sha256=u.SHA256, records=results, controls=controls)))
    report = HERE / 'results.json'
    if report.exists():
        check(json.loads(report.read_text(encoding="utf-8")) == output, 'saved report drift')
    else:
        report.write_text(json.dumps(output, indent=2) + '\n', encoding="utf-8")


if __name__ == '__main__':
    main()
