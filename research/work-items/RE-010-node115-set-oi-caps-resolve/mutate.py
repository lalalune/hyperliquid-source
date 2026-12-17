#!/usr/bin/env python3
"""RE-010 #3920: Rust mutation controls for the setOpenInterestCaps resolver.

Each mutation changes one rule of DexRegistry::resolve_open_interest_caps in a
scratch copy of the crate. src/dex-registry/tests/oi_caps_resolve_emulated.rs
must then fail against oracle.tsv. The unmutated copy must pass afterwards.

    python3 research/work-items/RE-010-node115-set-oi-caps-resolve/mutate.py <copy root>
"""
import os
import subprocess
import sys

LENGTH = ('            if coin.len() > 100 {\n'
          '                return Err(OiCapError::CoinTooLong);\n'
          '            }\n')
LOOKUP = '            let pdi = self.pdi_by_symbol(coin).ok_or(OiCapError::UnknownDex)?;\n'
ROW = '            let clearinghouse = &self.slots[pdi.0].clearinghouse;\n'
RANGE = ('            if let Some(cap) = cap {\n'
         '                if cap >= OI_CAP_LIMIT {\n'
         '                    return Err(OiCapError::CapTooLarge);\n'
         '                }\n'
         '                if cap < OI_CAP_MIN {\n'
         '                    return Err(OiCapError::CapTooLow);\n'
         '                }\n'
         '            }\n')
LOOP = '        let mut resolved = BTreeMap::new();\n        for (coin, cap) in caps {\n'
MUTATIONS = [
    ('half by integer division', '(cap as i64) < (current as f64 * 0.5) as i64', '(cap as i64) < current / 2'),
    ('minimum cap inclusive', 'if cap < OI_CAP_MIN {', 'if cap <= OI_CAP_MIN {'),
    ('cap bound exclusive', 'if cap >= OI_CAP_LIMIT {', 'if cap > OI_CAP_LIMIT {'),
    ('coin bound 99', 'if coin.len() > 100 {', 'if coin.len() >= 100 {'),
    ('last colon', 'let pdi = self.pdi_by_symbol(coin)',
     'let pdi = self.pdi_by_name(coin.rsplit_once(\':\').map_or("", |(d, _)| d))'),
    ('slot position as asset base', 'let word = (metadata.pdi.0 as u64)', 'let word = (pdi.0 as u64)'),
    ('missing OI accepted', '.ok_or(OiCapError::CapBelowHalfOpenInterest)?;', '.unwrap_or(0);'),
    ('last equal name', 'asset = Some(word);\n                    break;', 'asset = Some(word);'),
    # Review of 08278252b, finding 1: where the length check sits.
    ('length after DEX lookup', LENGTH + LOOKUP, LOOKUP + LENGTH),
    ('all lengths before entries', LOOP,
     '        let caps: Vec<_> = caps.into_iter().collect();\n'
     '        if caps.iter().any(|(coin, _)| coin.len() > 100) {\n'
     '            return Err(OiCapError::CoinTooLong);\n'
     '        }\n' + LOOP),
    # Finding 2: where the cap checks sit, and the unsigned bound.
    ('cap range before DEX lookup', LOOKUP, RANGE + LOOKUP),
    ('cap range before asset scan', ROW, RANGE + ROW),
    ('signed cap bound', 'if cap >= OI_CAP_LIMIT {', 'if (cap as i64) >= OI_CAP_LIMIT as i64 {'),
]


def run(root):
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(root, 'target'))
    p = subprocess.run(['cargo', 'test', '--offline', '--locked', '-q', '--manifest-path',
                        os.path.join(root, 'src/dex-registry/Cargo.toml'), '--test', 'oi_caps_resolve_emulated'],
                       capture_output=True, text=True, env=env)
    lines = (p.stdout + p.stderr).splitlines()
    message = next((lines[i + 1].strip() for i, line in enumerate(lines[:-1]) if 'panicked at' in line), '')
    return p.returncode, '\n'.join(lines), message


def main():
    root = sys.argv[1]
    path = os.path.join(root, 'src/dex-registry/src/registry.rs')
    original = open(path).read()
    survived = 0
    try:
        for name, old, new in MUTATIONS:
            if original.count(old) != 1:
                sys.exit('mutation %r: pattern not found once' % name)
            open(path, 'w').write(original.replace(old, new))
            code, log, message = run(root)
            if code != 0 and 'test result: FAILED' in log:
                print('%-28s fails: %s' % (name, message[:110]))
            else:
                survived += 1
                print('%-28s %s' % (name, 'SURVIVES' if code == 0 else 'does not build'))
    finally:
        open(path, 'w').write(original)
    code, _, _ = run(root)
    print('unmutated copy: %s' % ('passes' if code == 0 else 'FAILS'))
    print('%d of %d mutations fail the replay' % (len(MUTATIONS) - survived, len(MUTATIONS)))
    sys.exit(1 if survived or code else 0)


if __name__ == '__main__':
    main()
