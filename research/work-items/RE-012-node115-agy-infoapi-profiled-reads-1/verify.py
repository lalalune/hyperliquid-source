"""RE-012 #3921. Compare five compiled info-api profiled-lock read closures with node #115.

Reuses ELF, relocation, LSDA, and object verification from RE-011-i3922-transaction-count-read.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / 'research/work-items/RE-011-i3922-transaction-count-read/verify.py'
spec = importlib.util.spec_from_file_location('transaction_count_verify', BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

MEASURED_ROWS = 'drop_in_place$LT$$LP$f64$C$f64$C$$LP$info_read..model..Rows$C$'
ROWS = 'drop_in_place$LT$info_read..model..Rows$GT$'
PAIR_ROWS = 'drop_in_place$LT$$LP$info_read..model..Rows$C$'

MEASURED_REPLY = 'drop_in_place$LT$$LP$f64$C$f64$C$$LP$info_read..model..Reply$C$'
REPLY = 'drop_in_place$LT$info_read..model..Reply$GT$'
PAIR_REPLY = 'drop_in_place$LT$$LP$info_read..model..Reply$C$'

LOCAL_DROP = 'info_read..model..LocalPart'

READS = {
    'r_2a4a560': (
        0x2a4a560, 0x2a4ac50, 0x252a28, [0x29bb6fa, 0x29bbe9e],
        {0x235d840: 'reader_235d840', 0x29e95e0: MEASURED_ROWS, 0x29ed5a0: ROWS, 0x29e5c40: PAIR_ROWS},
    ),
    'r_2a389f0': (
        0x2a389f0, 0x2a391a8, 0x251d5c, [0x29d3e59, 0x29d4662],
        {0x2b91db0: 'reader_2b91db0', 0x29f09e0: LOCAL_DROP},
    ),
    'r_2a588d0': (
        0x2a588d0, 0x2a59152, 0x253518, [0x29ce7f9, 0x29cf002],
        {0x2ee5920: 'reader_2ee5920', 0x29e9110: MEASURED_ROWS, 0x29f2ee0: ROWS, 0x29e5840: PAIR_ROWS},
    ),
    'r_2a58040': (
        0x2a58040, 0x2a588ce, 0x2534a8, [0x29b1d99, 0x29b25a2],
        {0x2382fa0: 'reader_2382fa0', 0x29e95e0: MEASURED_ROWS, 0x29ed5a0: ROWS, 0x29e5c40: PAIR_ROWS},
    ),
    'r_2a3c600': (
        0x2a3c600, 0x2a3cea7, 0x252028, [0x29ca519, 0x29cad22],
        {0x2cfcc30: 'reader_2cfcc30', 0x29eb2c0: MEASURED_REPLY, 0x29e59c0: REPLY, 0x29e8220: PAIR_REPLY},
    ),
}
SHARED = {k: v for k, v in base.DIRECT.items() if k != 0x3d48970}
GOT = {k: v for k, v in base.GOT.items() if v[0] != 'sdallocx'}


def build(harness, target):
    from contextlib import ExitStack
    from elftools.elf.elffile import ELFFile
    subprocess.run(
        ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-q', '--', '-Csave-temps'],
        cwd=harness,
        check=True,
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)),
    )
    result = {}
    with ExitStack() as stack:
        objects = [
            ELFFile(stack.enter_context(p.open('rb')))
            for p in sorted((target / 'release/deps').glob('*.rcgu.o'))
            if '.info_read.' in p.name or '.sampler-' in p.name or '.sampler.' in p.name
        ]
        extern = {
            s.name: (obj, s)
            for obj in objects
            for s in obj.get_section_by_name('.symtab').iter_symbols()
            if s.name and isinstance(s['st_shndx'], int) and s['st_info']['bind'] == 'STB_GLOBAL'
        }
        for elf in objects:
            for sec in elf.iter_sections():
                for name in READS:
                    if sec.name.startswith(f'.text._ZN9info_read5reads9{name}28_$u7b$$u7b$closure'):
                        base.check(name not in result, 'duplicate body')
                        result[name] = base.extract(elf, sec, extern)
    base.check(result.keys() == READS.keys(), 'missing body')
    return result


def measure(sources):
    image, rows = base.target(), []
    base.GOT = GOT
    for name, (*extent, direct) in READS.items():
        base.READS = {name: tuple(extent)}
        base.DIRECT = {**SHARED, **direct}
        rows.append(base.validate(name, sources[name], image))
    return (
        b''.join(sources[n][0] for n in READS),
        dict(packet=HERE.name, component='info-api', target='node115', target_sha256=base.SHA, windows=rows),
    )


def committed():
    records = json.loads((HERE / 'records.json').read_text())
    body, sources, pos = (HERE / 'bodies.bin').read_bytes(), {}, 0
    for row in records['windows']:
        size = row['end'] - row['start']
        sources[row['name']] = body[pos:pos + size], row['compiler']
        pos += size
    return body, records, sources


VARIANTS = {
    'inclusive threshold': [('if wait + held > 3.0', 'if wait + held >= 3.0')],
    'atomic writer stamp': [
        (
            'let writer = t.writer.get();',
            'let writer = unsafe { std::sync::atomic::AtomicU64::from_ptr(t.writer.as_ptr()) }'
            '.load(std::sync::atomic::Ordering::Relaxed);',
        )
    ],
    'named measurement': [
        ('let (wait, held, (h, blocked)) = self.finish_sample(\n            allow,\n            measure(',
         'let measured = (\n            allow,\n            measure('),
        ('            }),\n        );',
         '            }),\n        );\n        let (wait, held, (h, blocked))'
         ' = self.finish_sample(measured.0, measured.1);'),
    ],
}


def variants(temp):
    raw = base.target()[0]
    for label, edits in VARIANTS.items():
        work = temp / label.replace(' ', '-')
        shutil.copytree(HERE / 'harness', work)
        path = work / 'src/lock.rs'
        text = path.read_text()
        for old, new in edits:
            base.check(text.count(old) == 1, 'variant anchor: ' + label)
            text = text.replace(old, new)
        path.write_text(text)
        sources = build(work, temp / 'target')
        sizes = []
        for name in ('r_2a4a560', 'r_2a588d0', 'r_2a3c600'):
            start, end = READS[name][:2]
            code, meta = sources[name]
            sizes.append(len(code))
            if len(code) == end - start:
                stats = base.compare(code, raw(start, end - start), meta['fields'])
                base.check(not stats['relocation_qualified'], label + ' unexpectedly matches ' + name)
        print(f'rejected variant: {label}, compiled sizes {sizes}')


def corruptions(sources):
    name = 'r_2a588d0'
    code, meta = sources[name]
    fields = meta['fields']
    flipped = bytearray(code)
    flipped[0] ^= 1
    moved = json.loads(json.dumps(meta, sort_keys=True))
    moved['fields'][3]['symbol'] = moved['fields'][0]['symbol'] + '_split'
    lsda = dict(meta, lsda='00' + meta['lsda'][2:])
    pool = json.loads(json.dumps(meta, sort_keys=True))
    key = next(k for k, v in pool['objects'].items() if 'pool' in v)
    pool['objects'][key]['pool'] = 'ff' * (len(pool['objects'][key]['pool']) // 2)
    swapped = json.loads(json.dumps(meta, sort_keys=True))
    glue = [f for f in swapped['fields'] if 'drop_in_place' in f['symbol']]
    a, b = glue[0]['symbol'], next(f['symbol'] for f in glue if f['symbol'] != glue[0]['symbol'])
    for field in glue:
        field['symbol'] = {a: b, b: a}.get(field['symbol'], field['symbol'])
    cases = {
        'opcode': (bytes(flipped), meta),
        'missing relocation': (code, dict(meta, fields=fields[1:])),
        'split binding': (code, moved),
        'LSDA': (code, lsda),
        'pool': (code, pool),
        'swapped cleanup': (code, swapped),
    }
    for label, case in cases.items():
        try:
            measure({**sources, name: case})
        except ValueError as error:
            print(f'rejected corruption: {label}: {error}')
        else:
            raise SystemExit('accepted corruption: ' + label)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    if args.write:
        with tempfile.TemporaryDirectory() as td:
            body, records = measure(build(HERE / 'harness', Path(td) / 'target'))
        (HERE / 'bodies.bin').write_bytes(body)
        (HERE / 'records.json').write_text(json.dumps(records, indent=2, sort_keys=True) + '\n')
        print('WROTE', len(body), 'bytes across', len(records['windows']), 'windows')
        return
    body, records, sources = committed()
    if args.controls or args.self_test:
        corruptions(sources)
        if args.controls:
            with tempfile.TemporaryDirectory() as td:
                variants(Path(td))
        print('PASS controls', base.SHA)
        return
    if args.rebuild:
        with tempfile.TemporaryDirectory() as td:
            sources = build(HERE / 'harness', Path(td) / 'target')
    base.check(measure(sources) == (body, records), 'committed evidence differs')
    print('PASS', 'offline rebuild' if args.rebuild else 'committed evidence', base.SHA)


if __name__ == '__main__':
    main()
