#!/usr/bin/env python3
"""Change one rule of DexRegistry::set_margin_modes at a time; the oracle replay must fail each time.

Works on a copy of the crate, its path dependencies and oracle.tsv in a temporary directory.
Run from the repository root:  python3 -B research/work-items/RE-007-i3920-set-margin-modes/mutate.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CRATES = ['dex-registry', 'node115-date-time-display', 'node115-hip3-disabled-record',
          'node115-hip3-disabled-state-codec', 'node-runtime/vendor/zmij-1.0.23']
BOUND = "            if coin.len() > 100 {\n                return Err(E::CoinTooLong);"
GROUP = """            if *selected.get_or_insert(pdi) != pdi {
                return Err(E::NotOneDex);
            }
"""
AUTH = """        self.authorize_hip3_action(pdi, Hip3DeployAction::SetMarginModes, caller)
            .map_err(E::Registry)?;
"""
RULES = """        for (&index, &(_, mode)) in found.iter().zip(modes) {
            if mode == 0 && hip3_no_cross {
                return Err(E::CrossNotSupported);
            }
            if mode != 0 && records[index].flag == 0 {
                return Err(E::NormalModeFixed);
            }
        }
"""
RECORDS = "        let records = &mut assets(&mut self.slots[pdi.0].clearinghouse).records;\n"
WRITE = """        for (index, &(_, mode)) in found.into_iter().zip(modes) {
            records[index].flag = mode;
        }
"""
MUTANTS = [
    ('coin bound 99', BOUND, BOUND.replace('> 100', '> 99')),
    ('coin bound 101', BOUND, BOUND.replace('> 100', '> 101')),
    ('two DEXes accepted', GROUP, '            selected.get_or_insert(pdi);\n'),
    ('empty list accepted', 'Ok((selected.ok_or(E::NotOneDex)?, found))', 'Ok((selected.unwrap_or(Pdi(1)), found))'),
    ('permission of another action', AUTH, AUTH.replace('SetMarginModes', 'SetMarginTableIds')),
    ('no authorization', AUTH, ''),
    ('authorization after the rules', AUTH + RECORDS + RULES,
     RECORDS + RULES + AUTH + RECORDS),
    ('no-cross setting ignored', RULES, RULES.replace('mode == 0 && hip3_no_cross', 'false')),
    ('no-cross setting stops mode 1', RULES, RULES.replace('mode == 0 && hip3_no_cross', 'mode < 2 && hip3_no_cross')),
    ('normal asset may change', RULES, RULES.replace('mode != 0 && records[index].flag == 0', 'false')),
    ('normal to normal refused', RULES, RULES.replace('mode != 0 && records', 'records')),
    ('strict isolated is fixed too', RULES, RULES.replace('flag == 0', 'flag != 1')),
    ('first refusal by rule, not by entry', RULES,
     """        if hip3_no_cross && modes.iter().any(|&(_, mode)| mode == 0) {
            return Err(E::CrossNotSupported);
        }
""" + RULES),
    ('valid prefix written', RULES + WRITE, RULES[:-10] + "            records[index].flag = mode;\n        }\n"),
    ('only the first entry written', WRITE, WRITE.replace('.zip(modes)', '.zip(modes).take(1)')),
]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for crate in CRATES:
            shutil.copytree(ROOT / 'src' / crate, tmp / 'src' / crate, ignore=shutil.ignore_patterns('target', 'identity'))
        packet = Path(__file__).resolve().parent.relative_to(ROOT)
        (tmp / packet).mkdir(parents=True)
        shutil.copy(ROOT / packet / 'oracle.tsv', tmp / packet)
        source = tmp / 'src/dex-registry/src/registry.rs'
        text = source.read_text()
        env = {**os.environ, 'CARGO_TARGET_DIR': str(tmp / 'target'), 'CARGO_INCREMENTAL': '0'}

        def run(changed):
            source.write_text(changed)
            return subprocess.run(['cargo', '+1.95.0', 'test', '-j4', '--locked', '--offline', '--manifest-path',
                                   str(tmp / 'src/dex-registry/Cargo.toml'), '--test', 'set_margin_modes_emulated'],
                                  env=env, capture_output=True, text=True)
        first = run(text)
        if first.returncode:
            sys.exit('the unchanged crate fails:\n' + first.stdout + first.stderr)
        print('unchanged: ok')
        failed = 0
        for name, old, new in MUTANTS:
            if text.count(old) != 1:
                sys.exit('%s: the source text occurs %d times' % (name, text.count(old)))
            got = run(text.replace(old, new))
            line = next((l for l in got.stdout.splitlines() if l.startswith('assertion') or ': ' in l and 'left' in l), '')
            detected = got.returncode and 'test result: FAILED' in got.stdout
            failed += bool(detected)
            print('%-34s %s %s' % (name, 'detected' if detected else 'NOT DETECTED', line.strip()))
        print('%d/%d detected' % (failed, len(MUTANTS)))
        sys.exit(failed != len(MUTANTS))


if __name__ == '__main__':
    main()
