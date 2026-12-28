"""Reproduce compiler frames for selected action-dispatch handlers, offline."""
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402


def build(out, wave, harness):
    def run(*args):
        model = '-Crelocation-model=pie' if wave == 1 else '-Ctarget-cpu=x86-64'
        subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--target=x86_64-unknown-linux-gnu',
                        '-Copt-level=3', model, '--out-dir', out, *args], cwd=out, check=True)

    if wave == 1:
        jem = ITEMS / 'RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs'
        run('--crate-type=rlib', '--crate-name=jem_abi', jem)
        run('--crate-type=rlib', '--crate-name=ext_abi', '-Cembed-bitcode=no', harness / 'ext_abi.rs')
        crates = ('set_rate', 'has_role', 'check_users')
        flags = ['-Coverflow-checks=yes', '--extern', 'jem_abi=libjem_abi.rlib',
                 '--extern', 'ext_abi=libext_abi.rlib']
    else:
        run('--crate-type=rlib', '--crate-name=ext_types', harness / 'ext_types.rs')
        crates = ('find_active_venue',)
        flags = ['--extern', 'ext_types=libext_types.rlib']
    for crate in crates:
        run('-Ccodegen-units=16', '--emit=obj', '-L', out, *flags, harness / (crate + '.rs'))


def extract(out, records, blob):
    for row in records:
        size = row['end'] - row['start']
        offset = row['source_offset']
        matches = []
        for path in sorted(out.glob('*.o')):
            obj = unwind.Object(path.read_bytes())
            for names, section, pos, length in obj.functions():
                if length != size:
                    continue
                if 'pattern' in row:
                    if not any(re.match(row['pattern'], name) for name in names):
                        continue
                elif row['harness_symbol'] not in names:
                    continue
                if obj.body(section, pos, size)[0] != blob[offset:offset + size]:
                    continue
                reloc = [(at - pos, kind, add) for at, (kind, _, add) in obj.relocations(section).items()
                         if pos <= at < pos + size]
                saved = [(r['offset'], r['kind'], r['addend']) for r in row['relocations']]
                unwind.require(sorted(reloc) == sorted(saved), 'wave relocations')
                matches.append(obj.frame(section, pos))
        unwind.require(len(matches) == 1, 'wave compiler match ' + hex(row['start']))
        frame, = matches
        yield hex(row['start']), {k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k]
                                  for k in unwind.FIELDS}


def model_rows(packet, addresses):
    models = json.loads((packet / 'records.json').read_bytes())['models']
    rows = [dict(start=int(m['address'], 16), end=int(m['address'], 16) + m['bytes'],
                 source_offset=m['source_offset'], pattern=m['symbol'], relocations=m['fields'])
            for m in models if int(m['address'], 16) in addresses]
    unwind.require(len(rows) == len(addresses), 'ThinLTO coverage')
    return rows


def thin_frames(packet, crate, edition, libraries, units, addresses):
    """Retain unlinked ThinLTO objects, using the repository allocator ABI."""
    harness = packet / 'harness'
    rows = model_rows(packet, addresses)
    with tempfile.TemporaryDirectory() as tmp:
        def run(*args):
            subprocess.run(['rustc', '+1.95.0', '-O', '--target=x86_64-unknown-linux-gnu',
                            '-Coverflow-checks=yes', '-Cembed-bitcode=yes', *args], cwd=tmp, check=True)

        jem = ITEMS / 'RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs'
        run('--edition=2021', '--crate-name=jem_abi', '--crate-type=rlib', jem)
        extern = ['--extern', 'tikv_jemallocator=libjem_abi.rlib']
        for name, folder, count in libraries:
            run('--edition=' + edition, '--crate-name', name, '--crate-type=rlib',
                f'-Ccodegen-units={count}', harness / folder / 'src/lib.rs')
            extern.extend(['--extern', f'{name}=lib{name}.rlib'])
        run('--edition=' + edition, '--crate-name', crate, f'-Ccodegen-units={units}', *extern,
            '-Csave-temps', '-Csymbol-mangling-version=v0', '-Clinker=true', '-Clto=thin',
            harness / 'src/main.rs')
        yield from extract(Path(tmp), rows, (packet / 'bodies.bin').read_bytes())


def index_frames(wd, spot):
    """Build the two IndexMap harnesses using only tracked library sources."""
    repo = HERE.parents[2]
    reserve = repo / 'src/node115-risk-spot-hold-reserve/vendor'
    release = repo / 'src/node115-risk-spot-hold-release/vendor'
    packet = ITEMS / ('RE-010-node115-spot-deploy-handlers' if spot else 'RE-010-node115-deposit-credit-direct')
    harness = packet / 'harness'

    def run(*args):
        subprocess.run(['rustc', '+1.95.0', '--target=x86_64-unknown-linux-gnu', '-Copt-level=3',
                        '-Coverflow-checks=yes', '-Cembed-bitcode=yes', '-Awarnings', '-L', wd, *args],
                       cwd=wd, check=True)

    def library(name, path, *args, edition='2021', units=16):
        run('--edition=' + edition, '--crate-name=' + name, '--crate-type=rlib',
            f'-Ccodegen-units={units}', *args, path)

    def extern(name):
        return ['--extern', f'{name}=lib{name}.rlib']

    library('jem_abi', ITEMS / 'RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs')
    library('equivalent', reserve / 'equivalent-1.0.3/src/lib.rs', edition='2015')
    library('hashbrown', reserve / 'hashbrown-0.15.2/src/lib.rs' if spot else release / 'hashbrown-0.15.4/src/lib.rs')
    library('indexmap', reserve / 'indexmap-2.7.1/src/lib.rs' if spot else release / 'indexmap-2.10.0/src/lib.rs',
            '--cfg', 'feature="std"', *extern('hashbrown'), *extern('equivalent'))
    if spot:
        library('lower', harness / 'lower/src/lib.rs')
        deps = extern('indexmap') + extern('lower')
        crate = 'node115_spot_deploy_handlers'
        variants = [('main', [0x5439240, 0x5439d70]), ('lookup', [0x2948700])]
    else:
        library('events', harness / 'events/src/lib.rs', '-Csymbol-mangling-version=v0')
        library('deposit', harness / 'deposit/src/lib.rs', '-Csymbol-mangling-version=v0',
                *extern('events'), *extern('indexmap'), units=2)
        deps = extern('deposit')
        crate = 'node115_deposit_credit_direct'
        variants = [('main', [0x2c00e90])]
    for name, addresses in variants:
        out = wd / name
        out.mkdir()
        feature = ['--cfg', 'feature="lookup-call"'] if name == 'lookup' else []
        run('--edition=2021', '--crate-name=' + crate, '-Ccodegen-units=' + ('16' if spot else '1'),
            '--extern', 'tikv_jemallocator=libjem_abi.rlib', *deps, '-Csave-temps', '-Csymbol-mangling-version=v0',
            '-Clinker=true', '-Clto=thin', '--out-dir', out, *feature, harness / 'src/main.rs')
        yield from extract(out, model_rows(packet, addresses), (packet / 'bodies.bin').read_bytes())


def rebuild():
    frames = {}
    for wave in (1, 2):
        packet = ITEMS / f'RE-010-i3924-action-dispatch-wave{wave}'
        with tempfile.TemporaryDirectory() as tmp:
            build(Path(tmp), wave, packet / 'harness')
            rows = json.loads((packet / 'records.json').read_bytes())['records']
            frames.update(extract(Path(tmp), rows, (packet / 'bodies.bin').read_bytes()))
    packet = ITEMS / 'RE-010-node115-l1map-fold-entry-3bee3a0'
    record = json.loads((packet / 'evidence.json').read_bytes())['compiled']
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(['rustc', '+1.95.0', '--crate-type=lib', '--crate-name=hl_action_l1map_fold',
                        '--edition=2021', '--target=x86_64-unknown-linux-gnu', '-Copt-level=3',
                        '-Coverflow-checks=on', '-Crelocation-model=pic', '--emit=obj',
                        '-o', Path(tmp) / 'fold.o', packet / 'harness/src/lib.rs'], check=True)
        row = dict(start=0x3bee3a0, end=0x3bee48d, source_offset=0, harness_symbol=record['symbol'],
                   relocations=record['relocations'])
        frames.update(extract(Path(tmp), [row], (packet / 'body.bin').read_bytes()))
    gov = ITEMS / 'RE-010-node115-gov-propose-handlers'
    for units, addresses in [(4, [0x2484830]), (2, [0x59daa80, 0x59daf10])]:
        frames.update(thin_frames(gov, 'node115_gov_propose_handlers', '2021',
                                  [('lower', 'lower', 16)], units, addresses))
    rate = ITEMS / 'RE-001-node115-l1map-rate-payload'
    frames.update(thin_frames(rate, 'node115_l1map_rate_payload', '2024',
                              [('row_rate', 'rate', 16), ('row_payload', 'payload', 20)], 16, [0x3c122f0]))
    for spot in (True, False):
        with tempfile.TemporaryDirectory() as tmp:
            frames.update(index_frames(Path(tmp), spot))
    return json.dumps(frames, sort_keys=True, indent=2) + '\n'


if __name__ == '__main__':
    sys.stdout.write(rebuild())
