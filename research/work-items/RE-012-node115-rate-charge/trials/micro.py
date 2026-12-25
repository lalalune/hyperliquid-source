"""Compile small stand-alone forms of the charge update with rustc 1.95.0 and print the
conditional-move and borrow instructions of each. Never runs the code.
Usage, from anywhere: python3 micro.py OUTPUT_DIRECTORY"""
import os, re, subprocess, sys

HEAD = '''pub struct Usage { pub amount: u64, pub requests: u64 }
pub struct Cfg { pub m: f64 }
unsafe extern "Rust" { fn ins(k: u64); }
'''
BODY = '''pub fn NAME(row: &mut Usage, amount: u64, alert: &Option<Cfg>, limit: u64) -> bool {
    unsafe { std::hint::assert_unchecked(COND) };
    row.amount = EXPR;
    if let Some(c) = alert { if row.amount as f64 > limit as f64 * c.m { unsafe { ins(K) } } }
    row.requests = row.requests.saturating_add(1);
    row.amount > limit
}
'''
SAT = 'row.amount.saturating_add(amount)'
FORMS = [
    ('v0', SAT, 'true'),
    ('v1', '{ let s = row.amount.wrapping_add(amount); if s < row.amount { u64::MAX } else { s } }', 'true'),
    ('v3', 'row.amount.checked_add(amount).map_or(u64::MAX, |v| v)', 'true'),
    ('v4', '{ let s = row.amount.wrapping_add(amount); if s < amount { u64::MAX } else { s } }', 'true'),
    ('v6', 'row.amount.checked_add(amount).unwrap_or(u64::MAX).max(row.amount)', 'true'),
    ('v7', 'u64::try_from(row.amount as u128 + amount as u128).unwrap_or(u64::MAX)', 'true'),
    ('v8', '(std::num::Saturating(row.amount) + std::num::Saturating(amount)).0', 'true'),
    ('v9', '{ let (s, o) = row.amount.overflowing_add(amount); if o || s < amount { u64::MAX } else { s } }', 'true'),
    ('v10', '{ let s = row.amount.saturating_add(amount); if s == u64::MAX { u64::MAX } else { s } }', 'true'),
    ('v11', 'row.amount.saturating_add(amount).max(amount)', 'true'),
    ('v12', 'row.amount.checked_add(amount).unwrap_or(u64::MAX).max(amount)', 'true'),
    ('a1', SAT, 'amount >= 1'),
    ('a2', SAT, 'limit >= 1 && limit <= 10000'),
    ('a3', SAT, 'amount >= 1 && limit >= 1 && limit <= 10000'),
]

def main():
    out = os.path.realpath(sys.argv[1])
    os.makedirs(out, exist_ok=True)
    src = HEAD + ''.join(BODY.replace('NAME', n).replace('EXPR', e).replace('COND', c).replace('K', str(i))
                         for i, (n, e, c) in enumerate(FORMS))
    rs, asm = os.path.join(out, 'm.rs'), os.path.join(out, 'm.s')
    open(rs, 'w').write(src)
    subprocess.run(['rustc', '+1.95.0', '--edition', '2024', '-C', 'opt-level=3', '-C', 'overflow-checks=on',
                    '--crate-type', 'lib', '--emit', 'asm', '-o', asm, rs], check=True)
    seen, cur = {}, None
    for line in open(asm):
        m = re.match(r'^_ZN1m\d+([av]\d+)17h', line)
        if m:
            cur = m.group(1)
            seen[cur] = []
        elif line.startswith('.Lfunc_end'):
            cur = None
        elif cur and re.match(r'\s+(cmov|sbb|adc)', line):
            seen[cur].append(line.split()[0])
    for name, expr, cond in FORMS:
        print('%-4s %-28s %-45s %s' % (name, ' '.join(seen.get(name, ['(merged with an identical body)'])), cond, expr))
    print('target 0x59db3a0 has: cmovb (to a copy of the sum), cmovae (back from the sum), and a separate cmove for requests')

main()
