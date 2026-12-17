"""Write candidate/src/tags.rs: a layout model of the #115 error enum dropped at 0x36dae30.

Variant and type names are placeholders. Only the drop-relevant payload of each variant is modelled;
filler payloads ([u64; N], [u8; N]) only force the tagged layouts observed in the target.
"""
from pathlib import Path

BD = 'Box<dyn std::error::Error + Send + Sync>'
SLOT = 'S'
P = {0: '[u64; 11]', 1: '[u8; 20]',
     126: 'anyhow::Error', 137: 'anyhow::Error',
     261: 'String, Vec<[u64; 2]>',
     192: 'rmp_serde::decode::Error', 193: 'rmp_serde::encode::Error', 194: 'serde_json::Error',
     215: 'u64, String', 216: 'u64, String', 352: 'u64, Inner'}
for t in (61, 200, 392):
    P[t] = SLOT
for t in (62, 82, 104, 134, 135, 189, 199, 240, 263, 265, 367, 381):
    P[t] = 'String'
IP = {0: '[u64; 9]', 1: '[u8; 3]', 3: 'u64, E3', 15: 'u64, T', 21: 'String', 27: 'String', 29: 'String',
      30: 'String', 31: 'u64, String', 34: 'V34, u64, u64', 36: BD}
TP = {0: '[u64; 4]', 22: 'Option<bytes::Bytes>', 23: SLOT, 37: BD}


def en(name, n, p, pre, default=None):
    body = ','.join(f'{pre}{i}' + (f'({p[i]})' if i in p else (f'({default})' if default else '')) for i in range(n))
    return 'pub enum %s {%s}' % (name, body)


def render():
    return '\n'.join([
        en('Error', 418, P, 'E'),
        en('Inner', 37, IP, 'I'),
        en('E3', 14, {11: 'T', 13: BD}, 'A'),
        'pub mod tm { use super::*; ' + en('T', 38, TP, 'T', 'u64') + ' }  pub use tm::T;',
        'pub enum X { X0([u64; 2]), X1(Box<str>) }',
        'pub struct V34 { s: Option<String>, x: Option<X> }',
        'pub enum S { U0, U1, A(String), U3 }',
    ]) + '\n'


if __name__ == '__main__':
    Path(__file__).resolve().parent.joinpath('candidate/src/tags.rs').write_text(render())
