"""Re-run the record and tracker #115 comparisons from saved Rust objects."""
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

V = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(V), str(V / 'builds')]
scratch = tempfile.TemporaryDirectory(dir='work')
D = Path(scratch.name).resolve()
os.environ.update(DATA=str(D), PACKET=str(D), CAPS=str(D / 'caps'))
import cap
import pack
import content

STARTS = ('0x22a79f0', '0x276ef80', '0x2ed8c30', '0x36cb530', '0x4515ea0', '0x4d43240')


def save(name, value):
    (D / name).write_bytes(gzip.compress(json.dumps(value, sort_keys=True).encode()))


def capture(dest, objects, starts):
    libdir = subprocess.check_output(['rustc', '+1.95.0', '--print', 'target-libdir'], text=True).strip()
    cap.STD = sorted(p for p in Path(libdir).glob('*.rlib') if p.name.split('-')[0] in
                     ('libstd', 'libcore', 'liballoc', 'libcompiler_builtins', 'libhashbrown'))
    if len(cap.STD) != 5:
        raise ValueError('missing standard libraries')
    windows = content.load()['windows']
    rows = []
    for a in starts:
        w = windows[a]
        rows.append(dict(start=int(a, 16), end=int(a, 16) + w['size'],
                         row=dict(id=w['record']), chain=[dict(rel=w['filled'])]))
    save('rows.json.gz', {'rev': '76f8af8acb96f312028638e64fb86d96e5cc9f81', 'rows': rows})
    save('slim.json.gz', [[a, 0, 0, 0, s] for a, s in content.Image().label.items()])
    for tag, path in objects:
        cap.run(tag, [path])
    import stdfix  # append rustc's published alternatives before packing the graph
    pack.main(D / 'caps2', D / 'slim.json.gz', D / 'rows.json.gz')
    graph = json.loads(gzip.open(D / 'compiled.json.gz').read())
    if not all(w['builds'] for w in graph['windows'].values()):
        raise ValueError('a body is missing')
    # Erase only the local checkout prefix in absolute compiler source paths.
    def redact(value):
        if isinstance(value, list):
            if len(value) == 2 and value[0] == 'bytes':
                raw = bytes.fromhex(value[1])
                for root in (b'/src/node-runtime/vendor/', b'/src/node115-risk-spot-hold-release/vendor/',
                             b'/src/node115-risk-spot-hold-reserve/vendor/'):
                    prefix, marker, suffix = raw.partition(root)
                    if marker and prefix.startswith(b'/'):
                        value[1] = (b'_' * len(prefix) + marker + suffix).hex()
                        break
            else:
                for child in value:
                    redact(child)
    redact(graph['fns'])
    dest = Path(dest)
    dest.mkdir(exist_ok=True)
    with gzip.open(D / 'keys.tsv.gz', 'rt') as keys:
        graph['keys'] = {k: v or None for k, v in (s.split('\t') for s in keys.read().splitlines())}
    (dest / 'compiled.json').write_text(json.dumps(graph, indent=1, sort_keys=True) + '\n')


if __name__ == '__main__':
    readers, names, dest = sys.argv[1:]
    if readers == '--tracker':
        capture(dest, [('tracker', Path(names))], ('0x366af60', '0x366b040'))
    else:
        capture(dest, [('enum', Path(readers) / 'release/deps'), ('names', Path(names) / 'release/deps')], STARTS)
