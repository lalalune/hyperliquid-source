"""MIT. Adapt RE-008-node115-validator-weight-folds to the vote archive's map."""
from pathlib import Path
import sys

w = Path(sys.argv[1])
stake = Path('research/work-items/RE-008-node115-validator-weight-folds/stake.rs').read_text()
base = (w/'base.rs').read_text()
start = base.index('// SPDX-License-Identifier: MIT\n// RE-008 #3926.')
end = base.index('#[inline(never)]\npub fn ext_share', start)
head = base[:start].replace('    fn sat_sum(', '    #[inline(never)]\n    fn sat_sum(')
head = head[:head.index('    match a.checked_add(b)')] + """
    let (x, carry) = a.overflowing_add(b);
    if carry { a.saturating_add(b) } else { x }
}
use std::collections::BTreeSet;
"""
types = stake[stake.index('type Key = '):stake.index('struct Selected')]
types = types.replace('[u8; 20]', 'Address').replace('u64', 'usize')
iterator = stake[stake.index('struct Selected'):stake.index('#[inline(never)]\n#[track_caller]')]
iterator = iterator.replace('u64', 'usize').replace('struct Selected', 'pub struct Selected')
for field in ['keys', 'stakes', '_source']:
    iterator = iterator.replace('    '+field+':', '    pub '+field+':')
rule = """
pub fn ext_weigh(stakes: &Stakes, validators: &BTreeSet<Key>) -> bool {
    let signed = Selected {
        keys: validators.iter(),
        stakes,
        _source: &validators,
    }.sat_sum();
    let total = stakes.iter().map(|(_, v)| *v).sat_sum();
    signed as u128 * 3 > total as u128 * 2
}
"""
users = stake[stake.index('// Additional uses'):].replace('#[no_mangle]', '')
for name in ('total', 'selected'):
    body = iterator
    if name == 'total':
        body = 'mod selected { use super::*;\n'+body+'}\nuse selected::Selected;\n'
    (w/(name+'.rs')).write_text(head+types+body+rule+users+base[end:])
