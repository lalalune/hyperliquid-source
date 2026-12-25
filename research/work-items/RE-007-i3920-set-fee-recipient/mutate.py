#!/usr/bin/env python3
"""Change one rule of DexRegistry::set_fee_recipient at a time; the oracle replay must fail each time.

Works on a copy of the crate, its path dependencies and oracle.tsv in a temporary directory.
Run from the repository root:  python3 -B research/work-items/RE-007-i3920-set-fee-recipient/mutate.py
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
NAME = """        if dex.len() > 100 {
            return Err(RegistryError::DexNameTooLong);
        }
        let pdi = self
            .pdi_by_name(dex)
            .ok_or(RegistryError::DexRegistrationMismatch)?;
        self.authorize_hip3_action(pdi, Hip3DeployAction::SetFeeRecipient, caller)?;
"""
AUTH = "        self.authorize_hip3_action(pdi, Hip3DeployAction::SetFeeRecipient, caller)?;\n"
KNOWN = """        if !account.has_state || account.is_vault {
            return Err(RegistryError::InvalidFeeRecipient);
        }
"""
CLASS = """        if recipient != [0; 20] {
            check_account_class(account.class, account.flag_7b8, account.flag_7b9)?;
        }
"""
WRITE = 'schema.fee_recipient = Some(recipient);'
MUTANTS = [
    ('name bound 99', NAME, NAME.replace('> 100', '> 99')),
    ('name bound 101', NAME, NAME.replace('> 100', '> 101')),
    ('permission of another action', AUTH, AUTH.replace('SetFeeRecipient', 'HaltTrading')),
    ('owner only', AUTH, AUTH.replace('SetFeeRecipient', 'MigrateDexQuoteToken')),
    ('no authorization', AUTH, ''),
    ('recipient before authorization', AUTH + KNOWN, KNOWN + AUTH),
    ('class before recipient state', KNOWN + CLASS, CLASS + KNOWN),
    ('unknown recipient accepted', KNOWN, KNOWN.replace('!account.has_state || ', '')),
    ('vault accepted', KNOWN, KNOWN.replace(' || account.is_vault', '')),
    ('class of the zero address read', CLASS, CLASS.replace('recipient != [0; 20]', 'true')),
    ('class ignored', CLASS, ''),
    ('flags swapped', CLASS, CLASS.replace('account.flag_7b8, account.flag_7b9', 'account.flag_7b9, account.flag_7b8')),
    ('oracle updater written', WRITE, 'schema.oracle_updater = Some(recipient);'),
    ('first value kept', WRITE, 'schema.fee_recipient.get_or_insert(recipient);'),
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
                                   str(tmp / 'src/dex-registry/Cargo.toml'), '--test', 'set_fee_recipient_emulated'],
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
