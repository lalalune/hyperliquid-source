"""RE-001 #3929. Bind five independently locked rlibs to the existing #115 evidence."""
from pathlib import Path
import gzip
import hashlib
import json
import runpy
import subprocess
import sys

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WORK = Path('work/adapters')
PACKETS = Path('research/work-items')
RUST = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3',
        f'--remap-path-prefix={Path.cwd()}=/node115']
CASES = [
    ('command-construction', 'cstring', 'owned_cstring', 'command-construction-probe', 2,
     'RE-012-command-construction-115', 'self.saw_nul = true;', 'self.saw_nul = false;'),
    ('fixed20-record-encoder', 'counter', 'varint_size_state', 'fixed20-record-probe', 7,
     'RE-005-fixed20-record-encoder-115', 'counter.checked_add(20)', 'counter.checked_add(19)'),
    ('gossip-rpc-request', 'reader', 'u64_reader_state', 'gossip-request-probe', 4,
     'RE-005-node115-gossip-rpc-request', 'charged.checked_add(4)', 'charged.checked_add(5)'),
    ('octet-record-encoder', 'scalar', 'varint_buffer_writer', 'octet-record-probe', 7,
     'RE-005-octet-record-encoder-115', 'scalar::write_u64(vector, *value)',
     'scalar::write_u64(vector, value.wrapping_add(1))'),
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fixture(parent, packet, columns):
    freeze = json.loads((packet / 'freeze.json').read_text())
    if columns == 4:
        raw = (parent / 'cases.tsv').read_bytes()
        if not (digest(raw) == freeze['fixtureSHA256']):
            raise AssertionError()
    else:
        raw = gzip.decompress(bytes.fromhex((packet / 'cases.tsv.gz.hex').read_text()))
        if not (digest(raw) == freeze.get('fixture_sha256', freeze.get('sha256'))):
            raise AssertionError()
        if not (digest((packet / 'oracle.py').read_bytes()) == freeze['oracle_sha256']):
            raise AssertionError()
        oracle = runpy.run_path(str(packet / 'oracle.py'))
        if not (raw == (oracle['render']() if columns == 7 else oracle['freeze']()[0])):
            raise AssertionError()
    rows = [line.split(b'\t') for line in raw.splitlines()]
    if not (len(rows) == freeze.get('cases', freeze.get('case_count'))):
        raise AssertionError()
    if not (all(len(row) == columns + 1 for row in rows)):
        raise AssertionError()
    inputs = b''.join(b'\t'.join(row[:-1]) + b'\n' for row in rows)
    expected = b''.join(row[-1] + b'\n' for row in rows)
    return inputs, expected


def compare(name, key, alias, probe, columns, packet, old, new):
    parent = Path('src/node115-' + name)
    src = parent if columns == 4 else parent / 'src'
    crate = 'node115_' + name.replace('-', '_')
    inputs, expected = fixture(parent, PACKETS / packet, columns)
    for profile in ['debug', 'release']:
        actual = subprocess.check_output([parent / 'target' / profile / probe], input=inputs)
        if not (actual == expected):
            raise AssertionError((name, profile))
    dep, = Path('work/remap', key, 'release').glob('lib*.rlib')
    extern = ['--extern', f'node115_{alias}={dep}', '-L', f'dependency={dep.parent}']
    if columns == 7:
        other = 'varint_buffer_writer' if key == 'counter' else 'varint_size_state'
        sibling = Path('work/remap', other.replace('_', '-'), 'release', f'libnode115_{other}.rlib')
        extern += ['--extern', f'node115_{other}={sibling}', '-L', f'dependency={sibling.parent}']
    for change in ['original', 'control']:
        folder = WORK / key / change
        folder.mkdir(parents=True, exist_ok=True)
        source = src / 'lib.rs'
        if change == 'control':
            code = source.read_text()
            if not (code.count(old) == 1):
                raise AssertionError()
            source = folder / 'control.rs'
            source.write_text(code.replace(old, new))
        library = folder / f'lib{crate}.rlib'
        exe = folder / 'probe'
        subprocess.check_call([*RUST, '--crate-type=rlib', '--crate-name', crate,
                               source, *extern, '-o', library])
        subprocess.check_call([*RUST, src / 'probe.rs', *extern, '--extern',
                               f'{crate}={library}', '-o', exe])
        actual = subprocess.check_output([exe], input=inputs)
        (folder / 'stdout').write_bytes(actual)
        if change == 'original':
            if not (actual == expected):
                raise AssertionError(key)
            print(key, 'rows', len(actual.splitlines()), 'matched Cargo debug, release and locked child',
                  'output_sha256', digest(actual), flush=True)
        else:
            differences = [i for i, (x, y) in enumerate(zip(actual.splitlines(),
                           expected.splitlines(), strict=True)) if x != y]
            if not (differences):
                raise AssertionError()
            print(key, 'control mismatches', len(differences), 'first_row_zero_based', differences[0])


def guards():
    verify = runpy.run_path(str(PACKETS / 'RE-007-node115-risk-spot-balance-guards/verify.py'))
    config = verify['load_config']()
    target = verify['Target']()
    obj = WORK / 'recon.o'
    subprocess.check_call([*verify['RUSTC'], *verify['COMMON'], *verify['MAIN_FLAGS'], '--extern',
                           'opaque=work/remap/opaque/release/libopaque.rlib', '-o', obj,
                           Path(config['crate']) / 'main.rs'])
    functions = verify['functions'](obj.read_bytes())
    bodies, records = verify['make_records'](config, target, functions)
    doc, committed, controls = verify['check_committed'](config, target)
    if not (bodies == committed and controls == 6):
        raise AssertionError()
    # Rust symbol hashes can vary. Require all relocation fields, destinations and alias groups.
    def comparable(rows):
        names = {}
        for record in rows:
            for rel in record['relocations']:
                rel['symbol'] = names.setdefault(rel['symbol'], len(names))
        return rows
    if not (comparable(records) == comparable(doc['records'])):
        raise AssertionError()
    print('opaque', digest(bodies), 'controls', controls, json.dumps(doc['summary'], sort_keys=True))


if __name__ == '__main__':
    if not __debug__ or digest(Path('artifacts/node/115/hl-node').read_bytes()) != TARGET:
        sys.exit('Need Python assertions and authenticated node #115')
    for case in CASES:
        compare(*case)
    guards()
