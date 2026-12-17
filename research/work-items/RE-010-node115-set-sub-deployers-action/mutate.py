#!/usr/bin/env python3
"""RE-010 #3920: Rust mutation controls for the raw 11 (setSubDeployers) action.

Each mutation changes one rule or the order of two checks in
DexRegistry::set_sub_deployers in a scratch copy of the crate.
src/dex-registry/tests/set_sub_deployers_action_emulated.rs must then fail
against oracle.tsv. The unmutated copy must pass afterwards.

    python3 research/work-items/RE-010-node115-set-sub-deployers-action/mutate.py <copy root>
"""
import os
import subprocess
import sys

REGISTRY = 'src/dex-registry/src/registry.rs'
NAME = ('        if dex.len() > SET_SUB_DEPLOYERS_MAX_LEN {\n'
        '            return Err(E::DexNameTooLong);\n'
        '        }\n')
LOOKUP = '        let pdi = self.pdi_by_name(dex).ok_or(E::UnknownDex)?;\n'
ITEMS = ('        if changes.len() > SET_SUB_DEPLOYERS_MAX_LEN {\n'
         '            return Err(E::TooManyItems(changes.len()));\n'
         '        }\n')
APPLY = '        slot.metadata.set_sub_deployers(changes).map_err(E::Apply)\n'
DISABLED = ('                if state.disabled_state != DisabledState::Na {\n'
            '                    return Err(E::DexDisabled(state.disabled_state));\n'
            '                }\n')
OWNER = ('                if schema.deployer != *caller {\n'
         '                    return Err(E::NotDeployer);\n'
         '                }\n')
# (name, [(old, new), ...]): each old text must occur exactly once when applied.
MUTATIONS = [
    ('item bound 101', [(ITEMS, ITEMS.replace('MAX_LEN {', 'MAX_LEN + 1 {'))]),
    ('name bound 101', [(NAME, NAME.replace('MAX_LEN {', 'MAX_LEN + 1 {'))]),
    ('items before authorization', [(ITEMS, ''), (LOOKUP, ITEMS + LOOKUP)]),
    ('items before the name bound', [(ITEMS, ''), (NAME, ITEMS + NAME)]),
    ('name bound after the lookup', [(NAME + LOOKUP, LOOKUP + NAME)]),
    ('name bound after authorization', [(NAME, ''), (ITEMS, NAME + ITEMS)]),
    ('items after the apply step', [(ITEMS + APPLY, APPLY.replace(')\n', ')?;\n') + ITEMS + '        Ok(())\n')]),
    ('sub-deployers authorized', [(OWNER, OWNER.replace(
        '*caller {', '*caller\n                    && !schema.sub_deployers.permissions.values()'
                     '.any(|users| users.contains(caller))\n                {'))]),
    ('disabled rows accepted', [(DISABLED, DISABLED.replace('!= DisabledState::Na', '== DisabledState::M'))]),
    ('owner before disabled', [(DISABLED + OWNER, OWNER + DISABLED)]),
]


def run(root):
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(root, 'target'))
    p = subprocess.run(['cargo', 'test', '--offline', '--locked', '-q', '--manifest-path',
                        os.path.join(root, 'src/dex-registry/Cargo.toml'), '--test',
                        'set_sub_deployers_action_emulated'],
                       capture_output=True, text=True, env=env)
    lines = (p.stdout + p.stderr).splitlines()
    message = next((lines[i + 1].strip() for i, line in enumerate(lines[:-1]) if 'panicked at' in line), '')
    return p.returncode, '\n'.join(lines), message


def main():
    root = sys.argv[1]
    path = os.path.join(root, REGISTRY)
    original = open(path).read()
    survived = 0
    try:
        for name, steps in MUTATIONS:
            text = original
            for old, new in steps:
                if text.count(old) != 1:
                    sys.exit('mutation %r: pattern not found once' % name)
                text = text.replace(old, new)
            open(path, 'w').write(text)
            code, log, message = run(root)
            open(path, 'w').write(original)
            if code != 0 and 'test result: FAILED' in log:
                print('%-32s fails: %s' % (name, message[:100]))
            else:
                survived += 1
                print('%-32s %s' % (name, 'SURVIVES' if code == 0 else 'does not build'))
    finally:
        open(path, 'w').write(original)
    code, _, _ = run(root)
    print('unmutated copy: %s' % ('passes' if code == 0 else 'FAILS'))
    print('%d of %d mutations fail the replay' % (len(MUTATIONS) - survived, len(MUTATIONS)))
    sys.exit(1 if survived or code else 0)


if __name__ == '__main__':
    main()
