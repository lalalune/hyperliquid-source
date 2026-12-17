#!/usr/bin/env python3
"""RE-010 #3920: Rust mutation controls for the setSubDeployers apply step.

Each mutation changes one rule of SubDeployers::apply_changes,
DexMetadata::set_sub_deployers or the Hip3DeployAction order in a scratch copy
of the crate. src/dex-registry/tests/sub_deployer_table_insert_emulated.rs must
then fail against oracle.tsv. The unmutated copy must pass afterwards.

    python3 research/work-items/RE-010-node115-sub-deployer-table-insert/mutate.py <copy root>
"""
import os
import subprocess
import sys

SUB = 'src/dex-registry/src/sub_deployers.rs'
SCHEMA = 'src/dex-registry/src/schema.rs'
RETAIN = '        next.permissions.retain(|_, users| !users.is_empty());\n'
REMOVE = ('            } else {\n'
          '                users.remove(&change.user);\n'
          '            }\n')
INSERT = ('            if change.allowed {\n'
          '                users.insert(change.user);\n')
SEEN = 'if !seen.insert((change.action, change.user)) {'
APPLY = ('                schema.sub_deployers = schema\n'
         '                    .sub_deployers\n'
         '                    .apply_changes(&schema.deployer, changes)?;\n')
ORD = '(self.is_hip3_star(), *self as u8).cmp(&(other.is_hip3_star(), *other as u8))'
MUTATIONS = [
    ('empty sets kept', SUB, RETAIN, ''),
    ('only named actions dropped', SUB, REMOVE + '        }\n' + RETAIN,
     '            } else {\n'
     '                users.remove(&change.user);\n'
     '                if users.is_empty() {\n'
     '                    next.permissions.remove(&change.action);\n'
     '                }\n'
     '            }\n'
     '        }\n'),
    ('four users allowed', SUB, 'pub const MAX_SUB_DEPLOYERS_PER_ACTION: usize = 3;',
     'pub const MAX_SUB_DEPLOYERS_PER_ACTION: usize = 4;'),
    ('limit checked per item', SUB, INSERT,
     INSERT + '                if users.len() > MAX_SUB_DEPLOYERS_PER_ACTION {\n'
              '                    return Err(SetSubDeployersError::TooManySubDeployers);\n'
              '                }\n'),
    ('deployer refused only when allowed', SUB, 'if change.user == *deployer {',
     'if change.allowed && change.user == *deployer {'),
    ('repeats keyed by user', SUB, SEEN, 'if !seen.insert(change.user) {'),
    ('repeats keyed with allowed', SUB, SEEN, 'if !seen.insert((change.action, change.user, change.allowed)) {'),
    ('Main row accepted', SCHEMA, 'Self::Main { .. } => Err(SetSubDeployersError::MainDex),',
     'Self::Main { .. } => Ok(()),'),
    ('items applied one by one', SCHEMA, APPLY,
     '                for change in changes {\n'
     '                    schema.sub_deployers = schema\n'
     '                        .sub_deployers\n'
     '                        .apply_changes(&schema.deployer, std::slice::from_ref(change))?;\n'
     '                }\n'),
    ('raw tag order', SUB, ORD, '(*self as u8).cmp(&(*other as u8))'),
]


def run(root):
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(root, 'target'))
    p = subprocess.run(['cargo', 'test', '--offline', '--locked', '-q', '--manifest-path',
                        os.path.join(root, 'src/dex-registry/Cargo.toml'), '--test',
                        'sub_deployer_table_insert_emulated'],
                       capture_output=True, text=True, env=env)
    lines = (p.stdout + p.stderr).splitlines()
    message = next((lines[i + 1].strip() for i, line in enumerate(lines[:-1]) if 'panicked at' in line), '')
    return p.returncode, '\n'.join(lines), message


def main():
    root = sys.argv[1]
    originals = {rel: open(os.path.join(root, rel)).read() for rel in (SUB, SCHEMA)}
    survived = 0
    try:
        for name, rel, old, new in MUTATIONS:
            path = os.path.join(root, rel)
            original = originals[rel]
            if original.count(old) != 1:
                sys.exit('mutation %r: pattern not found once' % name)
            open(path, 'w').write(original.replace(old, new))
            code, log, message = run(root)
            open(path, 'w').write(original)
            if code != 0 and 'test result: FAILED' in log:
                print('%-34s fails: %s' % (name, message[:100]))
            else:
                survived += 1
                print('%-34s %s' % (name, 'SURVIVES' if code == 0 else 'does not build'))
    finally:
        for rel, text in originals.items():
            open(os.path.join(root, rel), 'w').write(text)
    code, _, _ = run(root)
    print('unmutated copy: %s' % ('passes' if code == 0 else 'FAILS'))
    print('%d of %d mutations fail the replay' % (len(MUTATIONS) - survived, len(MUTATIONS)))
    sys.exit(1 if survived or code else 0)


if __name__ == '__main__':
    main()
