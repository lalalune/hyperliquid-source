'''Layout sweep driver for RE-008 node #115 L1Map<K, V>::entry (review follow-up, issue #3906).

Generates one entry user per (key, value) layout over src/node115-base/src/l1_map.rs, builds it exactly as
verify.py builds candidate.rs (bridge rlib + cdylib, ThinLTO, 16 codegen units, rustc 1.95.0), extracts the
L1Map::entry body each layout calls and compares it, outside relocation fields, with every complete #115 FDE of the
same length that has no registered window. It prints one line per layout (hit, near miss or no same-length FDE).
Nothing is registered or written; no captured binary is executed.

usage: sweep.py GRID   where GRID is one of the names in GRIDS
'''
import bisect
import collections
import importlib.util
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('l1map_entry_verify', HERE / 'verify.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
import byte_progress  # noqa: E402  (tools/ is on sys.path through verify.py)
from fde_extents import fde_extents  # noqa: E402

KEYS = {'kt48': '([u8; 32], u64, u64)', 'knz': 'std::num::NonZeroI64', 'ki64': 'i64', 'ki32': 'i32', 'knz32': 'std::num::NonZeroI32', 'k8': 'u8', 'k32': 'u32', 'k64': 'u64', 'k128': 'u128', 'ka20': '[u8; 20]', 'ka32': '[u8; 32]',
        'ks': 'String', 'kp': '(u64, u64)'}
VALUES = {'v8': 'u8', 'vb': 'bool', 'v32': 'u32', 'v64': 'u64', 'v128': 'u128', 'vo32': 'Option<u32>',
          'vo64': 'Option<u64>', 'va20': '[u8; 20]', 'va32': '[u8; 32]', 'vq2': '[u64; 2]', 'vq3': '[u64; 3]',
          'vq4': '[u64; 4]', 'vq5': '[u64; 5]', 'vq6': '[u64; 6]', 'vq8': '[u64; 8]', 'vs': 'String',
          'vs2': '(String, String)', 'vs3': '(String, String, String)', 'vv': 'Vec<u64>', 'vsq': '(String, u64)',
          'vbs': 'std::collections::BTreeSet<u64>', 'vbm': 'std::collections::BTreeMap<u64, u64>',
          'vbq6': '(std::collections::BTreeSet<u64>, [u64; 6])',
          'vs3q2': '(String, String, String, [u64; 2])', 'vbq8': '(std::collections::BTreeSet<u64>, [u64; 8])',
          'vsq8': '(String, [u64; 8])', 'vvq8': '(Vec<u64>, [u64; 8])', 'vs2q5': '(String, String, [u64; 5])',
          'vm96a': 'L1Map<u64, [u64; 11]>', 'vm96b': 'L1Map<[u8; 32], [u64; 8]>', 'vm96c': 'L1Map<[u8; 20], [u64; 9]>',
          'vr128': 'R128', 'vm160': '(L1Map<u64, [u32; 2]>, [u64; 16])', 'vv16': 'Vec<[u64; 2]>', 'vm64b': '(L1Map<u64, [u64; 11]>, [u64; 4])', 'vv104o': 'V104o', 'vv104': 'V104', 'vs128': 'S128', 'vs128n': 'S128n', 'vm72': '(L1Map<u64, [u64; 3]>, [u64; 5])',
          'vm96d': 'L1Map<u64, (u64, [u64; 10])>', 'vm96e': 'L1Map<(u64, u64), [u64; 10]>'}
# The kv grid stays the logged 8 x 23 grid; later keys and values are used only by named grids.
KV_KEYS = [k for k in KEYS if k not in ('knz', 'ki64', 'ki32', 'knz32')]
KV_VALUES = list(VALUES)[:23]
GRIDS = {'t48bare': [('kt48', 'vm64b')], 't48far': [('kt48', 'vm64b')],
         'b104bare': [('ka20', 'vv104')], 'b104far': [('ka20', 'vv104')], 'b104offfar': [('ka20', 'vv104o')],
         's128bare': [('k64', 'vs128')], 's128far': [('k64', 'vs128')], 's128i64far': [('ki64', 'vs128')],
         's128nfar': [('k64', 'vs128n')],
         'v16bare': [('ki32', 'vv16')], 'v16far': [('ki32', 'vv16')], 'v16u32far': [('k32', 'vv16')],
         'v16nzfar': [('knz32', 'vv16')],
         'm160bare': [('k64', 'vm160')], 'm160far': [('k64', 'vm160')],
         'nzbare': [('knz', 'vr128')], 'nzfar': [('knz', 'vr128')], 'nzi64far': [('ki64', 'vr128')],
         'n72bare': [('ka32', 'vm72')], 'n72ctx': [('ka32', 'vm72'), ('k64', 'vq3')],
         'n72ctxfar': [('ka32', 'vm72'), ('k64', 'vq3')],
         'nestbare': [('ka20', 'vm96b')], 'nestctx': [('ka20', 'vm96b'), ('ka32', 'vq8')],
         'nestctx2': [('ka20', 'vm96b'), ('ka32', 'vm96b')], 'nest': [(k, v) for k in KEYS for v in ('vm96a', 'vm96b', 'vm96c', 'vm96d', 'vm96e')], 'near': [('k64', 'vs3')], 'v88': [(k, v) for k in KEYS for v in ('vs3q2', 'vbq8', 'vsq8', 'vvq8', 'vs2q5')], 'kv': [(k, v) for k in KV_KEYS for v in KV_VALUES],
         'control': [('k64', 'v64'), ('ka20', 'v64'), ('ks', 'va20'), ('k64', 'vq3'), ('k64', 'vq6'), ('ka32', 'vs3')]}
R128_DEF = ('\x23[repr(C)]\n\x23[derive(Clone)]\n'
            'pub struct R128(pub [u64; 10], pub L1Map<u64, [u64; 2]>, pub [u64; 2]);\n')
S128_DEF = ('\x23[repr(C)]\n\x23[derive(Clone)]\n'
            'pub struct S128(pub [u64; 10], pub String, pub [u64; 3]);\n'
            '\x23[derive(Clone)]\npub struct S128n(pub [u64; 10], pub String, pub [u64; 3]);\n')
V104_DEF = ('\x23[repr(C)]\n\x23[derive(Clone)]\n'
            'pub struct V104(pub [u64; 2], pub Vec<[u64; 3]>, pub [u64; 8]);\n'
            '\x23[repr(C)]\n\x23[derive(Clone)]\npub struct V104o(pub [u64; 3], pub Vec<[u64; 3]>, pub [u64; 7]);\n')
ALL = '--all' in sys.argv
# Grids named *far add a user of the first layout in another module (codegen unit), which keeps its entry global.
FAR = sys.argv[1].endswith('far')
DETAIL = [a for a in sys.argv if a.startswith('--detail=')]
ATTR = chr(35) + '[unsafe(no_mangle)]'


def users(grid):
    out = []
    for k, v in grid:
        kt, vt = KEYS[k], VALUES[v]
        out.append(f'{ATTR}\npub fn sw_{k}_{v}(m: &mut L1Map<{kt}, {vt}>, k: &{kt}, v: &{vt}) {{\n'
                   f'    *m.entry(k.clone()).or_insert(v.clone()) = v.clone();\n}}\n')
        out.append(f'{ATTR}\npub fn sw_{k}_{v}_b(m: &mut L1Map<{kt}, {vt}>, k: &{kt}, v: &{vt}) -> usize {{\n'
                   f'    let _ = m.entry(k.clone()).or_insert(v.clone());\n    m.len()\n}}\n')
        out.append(f'{ATTR}\npub fn sw_{k}_{v}_c(m: &mut L1Map<{kt}, {vt}>, k: &{kt}, v: &{vt}) -> {vt} {{\n'
                   f'    m.entry(k.clone()).or_insert(v.clone()).clone()\n}}\n')
        if FAR and (k, v) == grid[0]:
            out.append(f'pub mod far_{k}_{v} {{\n    use super::*;\n    {ATTR}\n    pub fn sw_{k}_{v}_m(m: &mut L1Map<{kt}, {vt}>, k: &{kt}, v: &{vt}) {{\n'
                       f'        *m.entry(k.clone()).or_insert(v.clone()) = v.clone();\n    }}\n}}\n')
    if any(v == 'vr128' for _, v in grid):
        out.insert(0, R128_DEF)
    if any(v in ('vs128', 'vs128n') for _, v in grid):
        out.insert(0, S128_DEF)
    if any(v in ('vv104', 'vv104o') for _, v in grid):
        out.insert(0, V104_DEF)
    return '\n'.join(out)


def unregistered(data):
    reg = byte_progress.load_registry(V.ROOT)
    iv = sorted((w['start'], w['end']) for w in reg['windows'] if w.get('target') == 'node115')
    starts = [a for a, _ in iv]

    def free(a, e):
        i = bisect.bisect_left(starts, e)
        return not any(y > a for _, y in iv[max(0, i - 2):i])
    by_len = collections.defaultdict(list)
    for r in fde_extents(data)[1]:
        if ALL or free(r['start'], r['end']):
            by_len[r['end'] - r['start']].append(r)
    return by_len


def main():
    grid = GRIDS[sys.argv[1]]
    data = V.load()
    by_len = unregistered(data)
    head = V.FOUNDATION.read_text()
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / 'l1map.rs').write_text(head + '\n' + users(grid))
        cand = (HERE / 'candidate.rs').read_text()
        (Path(tmp) / 'candidate.rs').write_text(cand)
        subprocess.run(['rustc', '+1.95.0', *V.BRIDGE, str(HERE / 'bridge.rs'), '-o', 'libbridge.rlib'],
                       cwd=tmp, check=True, capture_output=True)
        subprocess.run(['rustc', '+1.95.0', *V.FLAGS, '--crate-name=down', '-L', '.', '--extern',
                        'bridge=libbridge.rlib', 'candidate.rs', '-o', 'down.so', *V.LINK],
                       cwd=tmp, check=True, capture_output=True)
        secs = V.sections(tmp)
        seen = {}
        for k, v in grid:
            name = f'sw_{k}_{v}'
            if '.text.' + name not in secs:
                print(name, 'user-inlined-or-missing')
                continue
            entries = set()
            for user in (name, name + '_b', name + '_c'):
                for obj in secs.get('.text.' + user, []):
                    entries |= {r['symbol'] for r in V.relocs(obj, '.text.' + user) if re.search(r'L1Map.*5entry', r['symbol'])}
            entries = sorted(entries)
            if len(entries) != 1:
                print(name, 'entry-not-called', len(entries))
                continue
            sym, code, rels, lsda, _ = V.extract(tmp, secs, entries[0])
            twin = seen.setdefault(code, name)
            mask = {i for r in rels for i in range(r['offset'], r['offset'] + 4)}
            best, hits = None, []
            for f in by_len.get(len(code), []):
                body = data[V.va_off(data, f['start']):V.va_off(data, f['end'])]
                d = sum(1 for i in range(len(code)) if code[i] != body[i] and i not in mask)
                if d == 0 and bool(f['lsda']) == (lsda is not None):
                    hits.append(hex(f['start']))
                if best is None or d < best[0]:
                    best = (d, hex(f['start']))
            for dd in DETAIL:
                lay, va = dd.split('=')[1].split('@')
                if lay == name:
                    f = next(x for x in fde_extents(data)[1] if x['start'] == int(va, 16))
                    body = data[V.va_off(data, f['start']):V.va_off(data, f['end'])]
                    for i in range(min(len(code), len(body))):
                        if code[i] != body[i] and i not in mask:
                            print('  diff', hex(i), code[max(0, i - 6):i + 6].hex(), body[max(0, i - 6):i + 6].hex())
            print(name, KEYS[k], '|', VALUES[v], 'len', len(code), 'same-len-candidates', len(by_len.get(len(code), [])),
                  'best', best, 'hits', hits, '' if twin == name else 'same-body-as ' + twin)
    return 0


if __name__ == '__main__':
    sys.exit(main())
