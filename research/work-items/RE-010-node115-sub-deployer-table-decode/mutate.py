#!/usr/bin/env python3
"""RE-010 #3920: Rust mutation controls for the sub-deployer table decoder.

Each mutation changes one rule of SubDeployers::from_entries or of the
Hip3DeployAction order in a scratch copy of the crate.
src/dex-registry/tests/sub_deployer_table_decode_emulated.rs must then fail
against oracle.tsv. The unmutated copy must pass afterwards.

    python3 research/work-items/RE-010-node115-sub-deployer-table-decode/mutate.py <copy root>
"""
import os
import subprocess
import sys

CHECK = ('            if permissions.insert(action, addresses).is_some() {\n'
         '                return Err(SubDeployerTableError::DuplicateKey);\n'
         '            }\n')
ORD = '(self.is_hip3_star(), *self as u8).cmp(&(other.is_hip3_star(), *other as u8))'
MUTATIONS = [
    ('last duplicate kept', CHECK, '            permissions.insert(action, addresses);\n'),
    ('first duplicate kept', CHECK, '            permissions.entry(action).or_insert(addresses);\n'),
    ('raw tag order', ORD, '(*self as u8).cmp(&(*other as u8))'),
    ('hip3Star tags first', ORD, '(!self.is_hip3_star(), *self as u8).cmp(&(!other.is_hip3_star(), *other as u8))'),
    ('star tags descending', ORD,
     '(self.is_hip3_star(), if self.is_hip3_star() { 7 - *self as u8 } else { *self as u8 })'
     '.cmp(&(other.is_hip3_star(), if other.is_hip3_star() { 7 - *other as u8 } else { *other as u8 }))'),
    # Review of f885be1b3: both survive a replay that only uses non-empty marker sets.
    ('empty sets dropped', CHECK, '            if addresses.is_empty() {\n                continue;\n            }\n' + CHECK),
    ('equal repeats merged', CHECK,
     '            if let Some(previous) = permissions.insert(action, addresses.clone()) {\n'
     '                if previous != addresses {\n'
     '                    return Err(SubDeployerTableError::DuplicateKey);\n'
     '                }\n'
     '            }\n'),
]


def run(root):
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(root, 'target'))
    p = subprocess.run(['cargo', 'test', '--offline', '--locked', '-q', '--manifest-path',
                        os.path.join(root, 'src/dex-registry/Cargo.toml'), '--test',
                        'sub_deployer_table_decode_emulated'],
                       capture_output=True, text=True, env=env)
    lines = (p.stdout + p.stderr).splitlines()
    message = next((lines[i + 1].strip() for i, line in enumerate(lines[:-1]) if 'panicked at' in line), '')
    return p.returncode, '\n'.join(lines), message


def main():
    root = sys.argv[1]
    path = os.path.join(root, 'src/dex-registry/src/sub_deployers.rs')
    original = open(path).read()
    survived = 0
    try:
        for name, old, new in MUTATIONS:
            if original.count(old) != 1:
                sys.exit('mutation %r: pattern not found once' % name)
            open(path, 'w').write(original.replace(old, new))
            code, log, message = run(root)
            if code != 0 and 'test result: FAILED' in log:
                print('%-22s fails: %s' % (name, message[:110]))
            else:
                survived += 1
                print('%-22s %s' % (name, 'SURVIVES' if code == 0 else 'does not build'))
    finally:
        open(path, 'w').write(original)
    code, _, _ = run(root)
    print('unmutated copy: %s' % ('passes' if code == 0 else 'FAILS'))
    print('%d of %d mutations fail the replay' % (len(MUTATIONS) - survived, len(MUTATIONS)))
    sys.exit(1 if survived or code else 0)


if __name__ == '__main__':
    main()
