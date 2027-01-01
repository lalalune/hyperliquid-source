"""RE-001 #3914. Four #115 block context writers and their field dispatch."""
import csv
import json
import lzma
from pathlib import Path
import runpy
import sys

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
X = runpy.run_path(str(HERE/'context.py'))
C, R, uc, require, encoded = (X[k] for k in ('C', 'R', 'uc', 'require', 'encoded'))
ARCHIVE = HERE/'checkpoint.json.xz'
ROOTS = {'plain': (0x4d93030, 901), 'inline': (0x276a2d0, 1129),
         'named': (0x421d2c0, 1129), 'exchange': (0x421d730, 812)}
GAPS = {
    'plain': {0x57ce100: (1031, 735), 0x57ceba0: (1031, 735), 0x57cf860: (1117, 1201),
              0x57d00b0: (1966, 405), 0x4e0f0d0: (121, 285)},
    'inline': {0x25e7670: (1031, 713), 0x25e7940: (1031, 713), 0x25e8750: (1117, 1184),
               0x25e9c70: (1966, 658), 0x282f2d0: (121, 285)},
    'named': {0x3d4f6d0: (1031, 713), 0x3d50270: (1031, 713), 0x41c6110: (1117, 1270),
              0x3d517e0: (1966, 626), 0x43096f0: (121, 285), 0x41a0380: (189, 172)},
    'exchange': {0x4504e20: (124, 434), 0x43cdf40: (124, 434), 0x4592eb0: (306, 323)},
}
STOP = ((1031, 'write_map_len'), (1031, 'write_array_len'), (1117, 'write_str'),
        (1966, 'write_uint'), (121, 'serialize_field'), (189, 'write_time'),
        (124, 'write_round'), (124, 'write_nonce'))
KEYS = 'hardfork_height hardfork height tx_index round time prev_time next_oid next_lid next_twap_id system_nonce use_system_nonce mac'.split()


def capture(folder):
    with lzma.open(HERE/'vectors.jsonl.xz') as f:
        require(f.read() == (folder/'vectors.jsonl').read_bytes(), 'exchange wire vectors')
    return {tag: X['extract'](folder, tag=tag, size=n, name_fragment='Context$', stop=STOP)
            for tag, (_, n) in ROOTS.items()}


def words(f):
    return [bytes.fromhex(d[1]).decode() for _, _, _, d in f['rel'] if d[0] == 'bytes']


def child(group, off):
    fs = group['functions']
    return fs[fs['0']['links'][str(off)]]


def schema(group, tag):
    main = group['functions']['0']
    labels = words(main)
    if tag in ('inline', 'named'):
        require(labels[2:4] == ['version', 'round'], 'nested hardfork')
        del labels[2:4]
        time, nonce = 765, 953
    elif tag == 'plain':
        require(words(child(group, 210)) == ['hardfork', 'version', 'round'], 'outlined hardfork')
        labels.insert(1, 'hardfork')
        time, nonce = 545, 729
    else:
        require(words(child(group, 208))[:2] == ['version', 'round'], 'exchange hardfork')
        require(len(labels) == 13 and labels.pop().startswith('internal error:'), 'diagnostic')
        time, nonce = 374, 563
    require(child(group, time) == child(group, time+(43 if tag == 'exchange' else 40)), 'time calls')
    if tag == 'named':
        require(words(child(group, time)) == ['Time'], 'time name')
    require(words(child(group, nonce))[0] == 'system_nonce', 'nonce key')
    labels.insert(10, 'system_nonce')
    require(labels == KEYS, 'wire order')


def controls(doc, t):
    for tag, dest in [('inline', 0x4309920), ('named', 0x282f170)]:
        other = ROOTS['named' if tag == 'inline' else 'inline'][0]
        require(C['compare'](t, other, doc[tag]['functions']['0']) == ('match', []) and
                C['compare'](t, dest, child(doc[tag], 765)) == ('extent', []), 'crossed time helpers')
    with lzma.open(X['PATH']) as f:
        previous = json.load(f, object_pairs_hook=_strict_object_pairs_263_2304)['functions']['0']
    root = doc['exchange']['functions']['0']
    require(C['compare'](t, ROOTS['exchange'][0], previous) == ('body', [556]) and
            all(C['compare'](t, a, root) == ('body', [556]) for a in X['ROOTS']), 'nonce convention')


def check(doc, nd, t):
    require(doc.keys() == ROOTS.keys(), 'builds')
    controls(doc, t)
    with (HERE.parent/'RE-001-node115-l1-shared-binary-inventory/operands.tsv').open() as f:
        missing = {int(r['start'], 16): int(r['not_recorded']) for r in csv.DictReader(f, delimiter='\t')}
    fields, rows = [], ['build\tstart\trole\tcompiled\ttarget\tverdict\tfixed\traw\tdata\tcalls\tsites']
    for tag, (root, _) in ROOTS.items():
        group, observed = doc[tag], {}
        table = X['check'](group, nd, t, roots=(root,), collect=(), gaps=GAPS[tag], observed=observed)
        schema(group, tag)
        header, *lines = table.splitlines()
        if not fields:
            fields.append('build\t'+header)
        fields.extend(tag+'\t'+line for line in lines)
        for a, (key, state) in sorted(observed.items()):
            f = group['functions'][key]
            code = bytes.fromhex(f['code'])
            row = [tag, hex(a), 'owned' if a == root else 'helper', len(code), t.fdes[a]['end']-a, state]
            metrics = ['-']*5
            if state == 'match':
                data = sum(d[0] != 'call' for _, _, _, d in f['rel']) if 'rel' in f else '-'
                if a == root:
                    require(data == missing[a], 'inventory coverage')
                metrics = [len(code)-4*len(f['fields']),
                           sum(b == c for b, c in zip(code, t.body(a, len(code)), strict=True)),
                           data, len(f['fields'])-data if data != '-' else '-', len(f['unwind']['sites'] or [])]
            rows.append('\t'.join(map(str, row+metrics)))
    print('Time paths distinct, nonce convention differs at +556, four sets of thirteen keys')
    return {'checkpoint.tsv': '\n'.join(rows)+'\n', 'checkpoint-fields.tsv': '\n'.join(fields)+'\n'}


if __name__ == '__main__':
    doc = json.loads(lzma.decompress(ARCHIVE.read_bytes()), object_pairs_hook=_strict_object_pairs_263_2304)
    if len(sys.argv) == 2:
        require(encoded(capture(Path(sys.argv[1]))) == encoded(doc), 'fresh compiler output')
    for name, table in check(doc, R['N'].Node(R['E'].Image()), uc.load_target()).items():
        require((HERE/name).read_text() == table, name)
