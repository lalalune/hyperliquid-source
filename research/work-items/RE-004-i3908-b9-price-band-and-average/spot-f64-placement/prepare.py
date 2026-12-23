from pathlib import Path

here = Path(__file__).resolve().parent
src = here.parent / 'harness/l1/src'
w = Path('work/i3908/float/l1/src')
w.mkdir(parents=True, exist_ok=True)
types = (src/'convert.rs').read_text()
rows = types[types.index('/// Spot pair'):types.index('const TEN')]
meta = types[types.index('#[repr(C)]\npub struct SpotMeta'):types.index('impl SpotMeta')]
(w/'lib.rs').write_text('pub mod convert {\n'+rows+meta+'}\npub mod spot_meta;\n')
lines = (src/'spot_meta.rs').read_text().splitlines()
lines[115:120] = [
    'use crate::convert::TokenInfo;',
    '#[inline]',
    'fn row(meta: &[TokenInfo], i: usize) -> &TokenInfo {',
    '    meta.get(i).                unwrap()',
    '}',
]
lines.extend([''] * (1052 - len(lines)))
lines.extend([
    '#[inline]',
    'fn digits(meta: &[TokenInfo], base: usize, quote: usize) -> u8 {',
    '        row(meta, quote).wei_decimals - row(meta, base).sz_decimals',
    '}',
])
(w/'spot_meta.rs').write_text('\n'.join(lines)+'\n'+(here/'scale.rs').read_text())
