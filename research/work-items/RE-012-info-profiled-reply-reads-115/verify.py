"""RE-012 #3921. Compare six compiled lock-scope closures with node #115.

The ELF, relocation, LSDA and object checks come from the transaction-count packet.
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

# start, end, LSDA, the two calls in the lock scope, reader binding, cleanup bindings
MEASURED = 'drop_in_place$LT$$LP$f64$C$f64$C$$LP$info_read..model..Reply$C$'
REPLY = 'drop_in_place$LT$info_read..model..Reply$GT$'
PAIR = 'drop_in_place$LT$$LP$info_read..model..Reply$C$'
READS = {
    'r_2a46780': (0x2a46780, 0x2a46de7, 0x2526fc, [0x29c91d9, 0x29c99e2],
                  {0x2cfa1e0: 'perp_annotations', 0x29e87b0: MEASURED, 0x29f2330: REPLY, 0x29e4f10: PAIR}),
    'r_2a5b250': (0x2a5b250, 0x2a5b8b7, 0x253724, [0x29bf929, 0x29c0132],
                  {0x2cfa3f0: 'token_annotations', 0x29e8b80: MEASURED, 0x29f2510: REPLY, 0x29e51a0: PAIR}),
    'r_2a3f080': (0x2a3f080, 0x2a3f6e7, 0x2521d4, [0x29d0479, 0x29d0c82],
                  {0x2cf9fd0: 'perp_categories', 0x29e7f70: MEASURED, 0x29f0ef0: REPLY, 0x29e3b90: PAIR}),
    'r_2a38440': (0x2a38440, 0x2a389ef, 0x251d14, [0x2a24cba, 0x2a253bb],
                  {0x2c68e80: 'deleg_user'}),
    'r_2a59830': (0x2a59830, 0x2a59e8d, 0x2535c8, [0x29b6099, 0x29b68a2],
                  {0x2666fe0: 'validator_votes', 0x29e9a40: MEASURED.replace('Reply', 'Rows'),
                   0x29e1210: REPLY.replace('Reply', 'Rows'), 0x29e6030: PAIR.replace('Reply', 'Rows')}),
    'r_2a36bc0': (0x2a36bc0, 0x2a37264, 0x251be0, [0x29b9139, 0x29b9942],
                  {0x237b7f0: 'collect_dexes', 0x29e9260: MEASURED.replace('Reply', 'Rows'),
                   0x29f3060: REPLY.replace('Reply', 'Rows'), 0x29e5910: PAIR.replace('Reply', 'Rows')}),
}
SHARED = {k: v for k, v in base.DIRECT.items() if k != 0x3d48970}
GOT = {k: v for k, v in base.GOT.items() if v[0] != 'sdallocx'}


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(harness, target):
    from contextlib import ExitStack
    from elftools.elf.elffile import ELFFile
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                    '-q', '--', '-Csave-temps'], cwd=harness, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    result = {}
    with ExitStack() as stack:
        objects = [ELFFile(stack.enter_context(p.open('rb'))) for p in
                   sorted((target / 'release/deps').glob('*.rcgu.o'))
                   if '.info_read.' in p.name or '.sampler-' in p.name or '.sampler.' in p.name]
        extern = {s.name: (obj, s) for obj in objects for s in obj.get_section_by_name('.symtab').iter_symbols()
                  if s.name and isinstance(s['st_shndx'], int) and s['st_info']['bind'] == 'STB_GLOBAL'}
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
    return (b''.join(sources[n][0] for n in READS),
            dict(packet=HERE.name, component='info-api', target='node115',
                 target_sha256=base.SHA, windows=rows))


def committed():
    records = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
    body, sources, pos = (HERE / 'bodies.bin').read_bytes(), {}, 0
    for row in records['windows']:
        size = row['end'] - row['start']
        sources[row['name']] = body[pos:pos + size], row['compiler']
        pos += size
    return body, records, sources


VARIANTS = {
    # The report threshold includes exactly three seconds.
    'inclusive threshold': [('if wait + held > 3.0', 'if wait + held >= 3.0')],
    # The writer stamp loads atomically before the guard is released.
    'atomic writer stamp': [
        ('let writer = t.writer.get();',
         'let writer = unsafe { std::sync::atomic::AtomicU64::from_ptr(t.writer.as_ptr()) }'
         '.load(std::sync::atomic::Ordering::Relaxed);')],
    # The sampling step receives a named tuple, not the measurement itself.
    'named measurement': [
        ('let (wait, held, (h, blocked)) = self.finish_sample(\n            allow,\n            measure(',
         'let measured = (\n            allow,\n            measure('),
        ('            }),\n        );', '            }),\n        );\n        let (wait, held, (h, blocked))'
         ' = self.finish_sample(measured.0, measured.1);')],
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
        for name in ('r_2a46780', 'r_2a5b250', 'r_2a3f080'):
            start, end = READS[name][:2]
            code, meta = sources[name]
            sizes.append(len(code))
            if len(code) == end - start:
                stats = base.compare(code, raw(start, end - start), meta['fields'])
                base.check(not stats['relocation_qualified'], label + ' unexpectedly matches ' + name)
        print(f'rejected variant: {label}, compiled sizes {sizes}')


def corruptions(sources):
    name = 'r_2a46780'
    code, meta = sources[name]
    fields = meta['fields']
    flipped = bytearray(code)
    flipped[0] ^= 1
    moved = json.loads(json.dumps(meta))
    moved['fields'][3]['symbol'] = moved['fields'][0]['symbol'] + '_split'
    lsda = dict(meta, lsda='00' + meta['lsda'][2:])
    pool = json.loads(json.dumps(meta))
    key = next(k for k, v in pool['objects'].items() if 'pool' in v)
    pool['objects'][key]['pool'] = 'ff' * (len(pool['objects'][key]['pool']) // 2)
    swapped = json.loads(json.dumps(meta))
    glue = [f for f in swapped['fields'] if 'drop_in_place' in f['symbol']]
    a, b = glue[0]['symbol'], next(f['symbol'] for f in glue if f['symbol'] != glue[0]['symbol'])
    for field in glue:
        field['symbol'] = {a: b, b: a}.get(field['symbol'], field['symbol'])
    cases = {'opcode': (bytes(flipped), meta), 'missing relocation': (code, dict(meta, fields=fields[1:])),
             'split binding': (code, moved), 'LSDA': (code, lsda), 'pool': (code, pool),
             'swapped cleanup': (code, swapped)}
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
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as td:
        if args.rebuild:
            sources = build(HERE / 'harness', Path(td) / 'target')
            result = measure(sources)
            if args.write:
                (HERE / 'bodies.bin').write_bytes(result[0])
                (HERE / 'records.json').write_text(json.dumps(result[1], indent=1) + '\n')
        else:
            sources = committed()[2]
            result = measure(sources)
        body, records, _ = committed()
        base.check(result == (body, records), 'committed evidence differs')
        if args.controls:
            corruptions(sources)
            variants(Path(td))
    print('PASS', 'offline rebuild' if args.rebuild else 'committed evidence', base.SHA)


if __name__ == '__main__':
    main()
