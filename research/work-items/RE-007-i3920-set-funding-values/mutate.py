#!/usr/bin/env python3
"""Change one rule of DexRegistry::set_funding_values at a time; the oracle replay must fail each time.

Copies dex-registry to a temporary directory and builds a small crate
around the replay src/hl-node/tests/set_funding_values_115.rs.
The number reader comes from src/action-dispatch, which stays unchanged.
Run from the repository root:  python3 -B research/work-items/RE-007-i3920-set-funding-values/mutate.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LENGTH = """            if text.len() > FUNDING_TEXT_MAX_LEN {
                return Err(E::TextTooLong);
            }
"""
NUMBER = "            let value = number(text).map_err(E::BadNumber)?;\n"
RANGE = """            if !setting.allows(value) {
                return Err(E::OutOfRange(setting));
            }
"""
AUTH = """        self.authorize_hip3_action(pdi, setting.action(), caller)
            .map_err(E::Registry)?;
"""
PUSH = "            pairs.push(((pdi.0 * 10_000 + index) as u64, value));\n"
MUTANTS = [
    ('text bound 99', 'FUNDING_TEXT_MAX_LEN: usize = 100', 'FUNDING_TEXT_MAX_LEN: usize = 99'),
    ('text bound 101', 'FUNDING_TEXT_MAX_LEN: usize = 100', 'FUNDING_TEXT_MAX_LEN: usize = 101'),
    ('number before text length', LENGTH + NUMBER, NUMBER + LENGTH),
    ('no authorization', AUTH, ''),
    ('permission of multipliers for all', 'setting.action(), caller', 'Hip3DeployAction::SetFundingMultipliers, caller'),
    ('authorization after the texts', AUTH, '        for &(_, text) in values {\n            number(text).map_err(E::BadNumber)?;\n        }\n' + AUTH),
    ('multiplier up to 10 exclusive', '(min..=max).contains', '(min..max).contains'),
    ('multiplier below 100', '=> (0.0, 10.0)', '=> (0.0, 100.0)'),
    ('interest rate not negative', '(-0.01, 0.01)', '(0.0, 0.01)'),
    ('clamp may be negative', '=> (0.0, 0.01)', '=> (-0.01, 0.01)'),
    ('bounds ignored', RANGE, ''),
    ('permission of clamps for interest rates', 'Self::InterestRate => Hip3DeployAction::SetFundingInterestRates',
     'Self::InterestRate => Hip3DeployAction::SetFundingClamps'),
    ('known asset moves to the end', """            Some((_, old)) => *old = value,
            None => map.push((asset, value)),""", """            Some(_) => {
                map.retain(|(key, _)| *key != asset);
                map.push((asset, value));
            }
            None => map.push((asset, value)),"""),
    ('known asset keeps its value', 'Some((_, old)) => *old = value', 'Some(_) => {}'),
    ('sorted by asset', 'None => map.push((asset, value)),', """None => {
                map.push((asset, value));
                map.sort_by_key(|(key, _)| *key);
            }"""),
    ('place without the DEX', 'pdi.0 * 10_000 + index', 'index'),
    ('valid prefix written', PUSH, PUSH + """            funding(&mut self.slots[pdi.0].clearinghouse)
                .insert(setting, (pdi.0 * 10_000 + index) as u64, value);
"""),
]


def main():
    with tempfile.TemporaryDirectory(dir=os.environ.get('MUTATE_DIR')) as tmp:
        tmp = Path(tmp)
        shutil.copytree(ROOT / 'src/dex-registry', tmp / 'src/dex-registry', ignore=shutil.ignore_patterns('target', 'identity'))
        manifest = tmp / 'src/dex-registry/Cargo.toml'
        manifest.write_text(manifest.read_text().replace('path = "../', 'path = "%s/' % (ROOT / 'src')))
        packet = Path(__file__).resolve().parent.relative_to(ROOT)
        (tmp / packet).mkdir(parents=True)
        shutil.copy(ROOT / packet / 'oracle.tsv', tmp / packet)
        replay = tmp / 'src/replay'
        (replay / 'tests').mkdir(parents=True)
        (replay / 'src').mkdir()
        (replay / 'src/lib.rs').write_text('')
        shutil.copy(ROOT / 'src/hl-node/tests/set_funding_values_115.rs', replay / 'tests')
        shutil.copy(ROOT / 'src/action-dispatch/Cargo.lock', replay)
        (replay / 'Cargo.toml').write_text("""[workspace]
[package]
name = "replay"
version = "0.0.0"
edition = "2024"
[dev-dependencies]
dex-registry = { path = "../dex-registry" }
action-dispatch = { path = "%s" }
""" % (ROOT / 'src/action-dispatch') + '\n' + patches())
        source = tmp / 'src/dex-registry/src/registry/funding.rs'
        text = source.read_text()
        env = {**os.environ, 'CARGO_TARGET_DIR': str(tmp / 'target'), 'CARGO_INCREMENTAL': '0', 'CARGO_PROFILE_DEV_DEBUG': '0'}

        def run(changed):
            source.write_text(changed)
            return subprocess.run(['cargo', '+1.95.0', 'test', '-j4', '--offline', '--manifest-path',
                                   str(replay / 'Cargo.toml')], env=env, capture_output=True, text=True)
        first = run(text)
        if first.returncode:
            sys.exit('the unchanged crate fails:\n' + first.stdout + first.stderr)
        print('unchanged: ok')
        failed = 0
        for name, old, new in MUTANTS:
            if text.count(old) != 1:
                sys.exit('%s: the source text occurs %d times' % (name, text.count(old)))
            got = run(text.replace(old, new))
            line = next((l for l in got.stdout.splitlines() if l.startswith('assertion')), '')
            detected = got.returncode and 'test result: FAILED' in got.stdout
            failed += bool(detected)
            print('%-38s %s %s' % (name, 'detected' if detected else 'NOT DETECTED', line.strip()[:110]))
        print('%d/%d detected' % (failed, len(MUTANTS)))
        sys.exit(failed != len(MUTANTS))


def patches():
    """The [patch.crates-io] table of action-dispatch with absolute paths."""
    lines = (ROOT / 'src/action-dispatch/Cargo.toml').read_text().split('[patch.crates-io]', 1)
    if len(lines) == 1:
        return ''
    table = lines[1].split('\n[', 1)[0]
    return '[patch.crates-io]' + table.replace('path = "', 'path = "%s/' % (ROOT / 'src/action-dispatch'))


if __name__ == '__main__':
    main()
