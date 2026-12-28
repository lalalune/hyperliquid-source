"""Compile node #115 Pool::new from the current transport sources, twice."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = HERE.with_name('RE-012-node115-pool-constructor')
WORKER = HERE.with_name('RE-012-node115-admission-worker')
sys.path.insert(0, str(SOURCE))
import proof
from objects import describe

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LOCK = 'da9ea84eb300c43a8548849588aac8e26eb86b69e16c149908f0e290a73f39e5'
MANIFEST = '178265f26f3f1ae670fee377e61141882768dc585a7b1ec07091b1a6a581b3e1'
BODY = '4e377a46b78ea11d067a8c3ba1c34b10642b4524faa42c7dc0cf20cbc737d371'
BASE = HERE.with_name('RE-012-node115-ip-semaphore-constructor')
HISTORY = BASE.with_name(BASE.name + '-validation') / 'e122cba201-rebuilt.hex'
PRIOR = '500d901985cde2b539e50e0bb93b0fe6f43debd2967bbbc640136a7b61781c2c'


def inputs(work):
    # Retain the locked dependency harness. Its old top-level program also
    # re-exported timing::Cadence, which has since moved to ip_semaphore.
    driver = work / 'inputs/research/work-items/ip-admission'
    (driver / 'src').mkdir(parents=True)
    (work / 'inputs/src').symlink_to(ROOT / 'src', target_is_directory=True)
    for name, source, expected in [('Cargo.lock', HERE / 'admission.lock', LOCK),
                                    ('Cargo.toml', WORKER / 'Cargo.toml', MANIFEST)]:
        proof.require(proof.sha(source.read_bytes()) == expected, name)
        shutil.copyfile(source, driver / name)
    module = 'pub mod ip_semaphore;'
    code = (SOURCE / 'main.rs').read_text(encoding="utf-8")
    proof.require(code.count(module) == 1, 'driver declaration')
    (driver / 'src/main.rs').write_text(code.replace(
        module, '#[path = "../../../../src/net-utils/src/ip_semaphore.rs"]\n' + module), encoding="utf-8")
    return driver / 'Cargo.toml'


def build(work):
    manifest = inputs(work)
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / 'main'),
               RUSTFLAGS='-Csave-temps --remap-path-prefix=src/../../../../src/net-utils=net_utils')
    with (work / 'build.json').open('wb') as f:
        subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release',
                        '--manifest-path', manifest, '--config',
                        'profile.release.package.ip-admission.codegen-units=15',
                        '--bin', 'ip-admission', '--message-format=json'],
                       env=env, check=True, stdout=f)
    for variant in ['exact', 'control']:
        cmd = [sys.executable, '-B', SOURCE / 'build.py', work / 'build.json', work / variant]
        subprocess.run(cmd + (['--control'] if variant == 'control' else []), check=True)


def baselines(target, source, fields):
    # The active unplaced comparison and its archived predecessor use the same
    # four-byte fields. Neither participates in selecting placement addresses.
    saved = json.loads((BASE / 'records.json').read_bytes())['records'][0]
    current = bytes.fromhex((BASE / 'rebuilt.hex').read_text(encoding="utf-8").splitlines()[0])
    proof.require((saved['start'], saved['end']) == (proof.POOL, proof.POOL + 1402)
                  and saved['target_body_sha256'] == proof.sha(target)
                  and saved['relocations'] == fields, 'base extent, target or fields')
    proof.require(current == source and proof.sha(source) == saved['source_body_sha256'] == BODY,
                  'base compiler section')
    base = proof.compare(current, target, fields)
    proof.require(base == saved['comparison'] and base['raw_equal_bytes'] == 1244
                  and base['equal_non_relocation_bytes'] == 1242
                  and not base['non_relocation_difference_offsets'], 'base comparison')
    previous = bytes.fromhex(HISTORY.read_text(encoding="utf-8").splitlines()[0])
    proof.require(proof.sha(previous) == PRIOR, 'e122cba201 body')
    before = proof.compare(previous, target, fields)
    offsets = [173, 188, 211, 368, 376, 384, 407, 426, 441, 456, 464, 478,
               491, 499, 507, 536, 558, 565, 574, 582, 1106, 1121, 1143, 1278]
    proof.require(before['raw_equal_bytes'] == 1196 and before['equal_non_relocation_bytes'] == 1194
                  and before['non_relocation_difference_offsets'] ==
                  [i for off in offsets for i in (off, off + 1)], 'e122cba201 comparison')
    return before, base


def inspect(im, work):
    # Reuse the original packet's strict object, symbol, data and LSDA checks.
    record = json.loads((SOURCE / 'records.json').read_bytes())
    proof.require(record['target_sha256'] == SHA, 'pool packet')
    units = proof.PoolUnits(work / 'exact')
    proof.require(describe(units) == json.loads((HERE / 'inputs.json').read_bytes()),
                  'independently extracted relocation inputs')
    fn = proof.select(units.group, '4Pool3new', proof.POOL)
    actual = proof.row(im, units, proof.POOL, fn, 0)
    target = bytes.fromhex(actual['target'])
    helpers = {}
    actual['bindings'] = [
        proof.bind(im, units, fn, target, rel, dest, helpers)
        for rel, dest in zip(fn[0].rela(fn[2]), proof.DESTS, strict=True)]
    proof.require(actual['source_body_sha256'] == BODY and len(fn[3]) == 1402,
                  'constructor object hash or length')
    proof.require(json.loads(json.dumps(actual)) == record['records'][0], 'constructor record')
    proof.require(proof.unwind(im, fn) == record['unwind'], 'LSDA')
    proof.require(proof.controls(fn, actual) == {'redirects': 40, 'unmasked': 1242}, 'controls')
    proof.require(bytes.fromhex((SOURCE / 'rebuilt.hex').read_text(encoding="utf-8").splitlines()[0]) == fn[3],
                  'stored constructor bytes')
    compared = actual['comparison']
    before, base = baselines(target, fn[3], actual['relocations'])
    proof.require(base == compared, 'live object differs from the unplaced baseline')
    control = proof.PoolUnits(work / 'control')
    alternate = proof.select(control.group, '4Pool3new', proof.POOL)
    neg = proof.row(im, control, proof.POOL, alternate, 0)
    proof.require(neg['relocations'] == actual['relocations'] and
                  neg['source_body_sha256'] == record['variants'][0]['source_body_sha256'] and
                  neg['comparison'] == record['variants'][0]['comparison'], 'binding-order control')
    # Previously unmatched helper code can drift independently of the caller.
    mismatches = []
    qualified = 0
    for pc, child in sorted(helpers.items()):
        helper = proof.row(im, units, pc, child, 0)
        if helper['comparison'] is None:
            mismatches.append((hex(pc), helper['end'] - pc, helper['source_size']))
        else:
            proof.require(helper['comparison']['relocation_qualified'], f'helper {pc:#x}')
            qualified += 1
    proof.require(qualified == 15 and mismatches == [
        ('0x1548bb0', 909, 446), ('0x154c700', 1547, 564), ('0x15516f0', 1790, 725)
    ], 'unexpected helper set or size')
    return dict(start=hex(actual['start']), end=hex(actual['end']),
                object=actual['source_body_sha256'], target=actual['target_body_sha256'],
                raw_equal=compared['raw_equal_bytes'], outside_relocations=compared['equal_non_relocation_bytes'],
                residual=compared['non_relocation_difference_offsets'],
                bindings=len(actual['bindings']), lsda_sites=len(record['unwind']['entries']),
                prior_residual=len(before['non_relocation_difference_offsets']),
                control_residual=len(neg['comparison']['non_relocation_difference_offsets']),
                mutation_checks=record['controls'], qualified_helpers=qualified,
                helper_mismatches_target_then_source=mismatches)


def main():
    os.chdir(ROOT)
    proof.require(proof.SHA256 == SHA, 'wrong target')
    im = proof.image()
    print('RE-012 #3911 node115', SHA)
    version = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    proof.require('host: x86_64-unknown-linux-gnu' in version and
                  '59807616e1fa2540724bfbac14d7976d7e4a3860' in version, 'rustc pin')
    print(version.strip())
    (ROOT / 'work').mkdir(exist_ok=True)
    results = []
    for attempt in (1, 2):
        with tempfile.TemporaryDirectory(dir=ROOT / 'work') as d:
            work = Path(d)
            build(work)
            result = inspect(im, work)
            results.append(result)
            print('build', attempt, json.dumps(result, sort_keys=True), flush=True)
    proof.require(results[0] == results[1], 'different object or comparison')


if __name__ == '__main__':
    main()
