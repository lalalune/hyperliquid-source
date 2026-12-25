#!/usr/bin/env python3
"""Change one rule of action_dispatch::deployer_oracle at a time; the oracle replay must fail each time.

Copies action-dispatch to a temporary directory, with absolute paths to the crates it uses.
Run from the repository root:  python3 -B research/work-items/RE-007-i3920-set-oracle/mutate.py
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path('research/work-items') / Path(__file__).resolve().parent.name
PARSE = """    let oracle = dex.parse(&submitted.oracle)?;
    let external = dex.parse(&submitted.external)?;
"""
MISSING = """    let mut markets = dex.markets.iter().zip(&external);
    if markets.any(|(market, price)| !market.halted && price.is_none()) {
        return Err(Refusal::Text("externalPerpPxs missing perp".into()));
    }
"""
MARKS = """    if submitted.marks.len() > MAX_MARKS {
        return Err(Refusal::Text("too many mark px inputs".into()));
    }
"""
SOON = """    if too_soon {
        return Err(Refusal::Tag(0x7c));
    }
"""
LENGTH = """            if text.len() > MAX_TEXT {
                return Err(Refusal::Tag(0x158));
            }
"""
MUTANTS = [
    ('9999 entries', 'MAX_ENTRIES: usize = 10_000', 'MAX_ENTRIES: usize = 9_999'),
    ('10001 entries', 'MAX_ENTRIES: usize = 10_000', 'MAX_ENTRIES: usize = 10_001'),
    ('mark maps not counted', '            && self.marks.iter().all(|mark| mark.len() <= MAX_ENTRIES)\n', ''),
    ('external coins looked up first', '[&self.oracle, &self.external]', '[&self.external, &self.oracle]'),
    ('mark coins not looked up', '.chain(&self.marks)', ''),
    ('three mark maps', 'MAX_MARKS: usize = 2', 'MAX_MARKS: usize = 3'),
    ('2.499 s between updates', 'MIN_INTERVAL_MS: u64 = 2_500', 'MIN_INTERVAL_MS: u64 = 2_499'),
    ('2.501 s between updates', 'MIN_INTERVAL_MS: u64 = 2_500', 'MIN_INTERVAL_MS: u64 = 2_501'),
    ('texts of 101 bytes', 'MAX_TEXT: usize = 100', 'MAX_TEXT: usize = 101'),
    ('texts of 99 bytes', 'MAX_TEXT: usize = 100', 'MAX_TEXT: usize = 99'),
    ('text length not checked', LENGTH, ''),
    ('external texts read first', PARSE, ''.join(reversed(PARSE.splitlines(True)))),
    ('external price not required', MISSING, ''),
    ('external price required when halted', '!market.halted && price.is_none()', 'price.is_none()'),
    ('number of marks before missing prices', MISSING + MARKS, MARKS + MISSING),
    ('interval before the texts', None, None),
    ('interval not checked', SOON, ''),
    ('upper middle of two marks', 'if values.len() % 2 == 1', 'if values.len() % 2 < 2'),
    ('marks without the last trade', 'submitted.chain([book])', 'submitted'),
    ('last trade in other units', '6 - i32::from', '5 - i32::from'),
    ('marks not sorted', '        values.sort();\n', ''),
    ('missing prices of halted assets reported', '(!market.halted).then(', 'true.then('),
    ('missing mark named as oracle', 'missing("Mark")', 'missing("Spot")'),
    ('external label', '"external perp"', '"external"'),
    ('no message for a missing external price', '(external[index], "external perp", None)', '(external[index], "external perp", missing("ExternalPerp"))'),
    ('factor of the band', 'factor: dex.daily_px_range,', 'factor: dex.daily_px_range + 1,'),
    ('asset without the DEX', 'self.index * 10_000 + index as u64', '10_000 + index as u64'),
]


def main():
    with tempfile.TemporaryDirectory(dir=os.environ.get('MUTATE_DIR')) as tmp:
        tmp = Path(tmp)
        crate = tmp / 'src/action-dispatch'
        shutil.copytree(ROOT / 'src/action-dispatch', crate, ignore=shutil.ignore_patterns('target', 'tests'))
        manifest = crate / 'Cargo.toml'
        text = re.sub(r'(?s)\n\[\[test\]\].*?(?=\n\[|\Z)', '', manifest.read_text())
        manifest.write_text(text.replace('path = "../', 'path = "%s/' % (ROOT / 'src')))
        (crate / 'tests').mkdir()
        shutil.copy(ROOT / 'src/action-dispatch/tests/deployer_oracle_115.rs', crate / 'tests')
        (tmp / PACKET).mkdir(parents=True)
        shutil.copy(ROOT / PACKET / 'oracle.tsv', tmp / PACKET)
        env = {'CARGO_TARGET_DIR': str(tmp / 'target'), 'CARGO_INCREMENTAL': '0', 'CARGO_PROFILE_DEV_DEBUG': '0',
               'CARGO_PROFILE_TEST_DEBUG': '0'}

        def run():
            return subprocess.run(['cargo', '+1.95.0', 'test', '-j4', '--offline', '--manifest-path', str(manifest),
                                   '--test', 'deployer_oracle_115'], env={**os.environ, **env}, capture_output=True, text=True)
        first = run()
        if first.returncode:
            sys.exit('the unchanged crate fails:\n' + first.stdout + first.stderr)
        print('unchanged: ok')
        source, failed = crate / 'src/deployer_oracle.rs', 0
        text = source.read_text()
        for name, old, new in MUTANTS:
            if old is None:
                changed = text.replace(SOON, '').replace(PARSE, SOON + PARSE)
            else:
                if text.count(old) != 1:
                    sys.exit('%s: the source text occurs %d times' % (name, text.count(old)))
                changed = text.replace(old, new)
            source.write_text(changed)
            got = run()
            detected = got.returncode and 'test result: FAILED' in got.stdout
            failed += bool(detected)
            line = next((l for l in got.stdout.splitlines() if l.startswith('assertion')), '' if detected else got.stderr[-300:])
            print('%-42s %s %s' % (name, 'detected' if detected else 'NOT DETECTED', line.strip()[:110]), flush=True)
        print('%d/%d detected' % (failed, len(MUTANTS)))
        return int(failed != len(MUTANTS))


if __name__ == '__main__':
    sys.exit(main())
