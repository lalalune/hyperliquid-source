'''How the match depends on codegen units: builds node.rs at several unit counts and counts equal functions.'''
import re
import subprocess
import tempfile
from pathlib import Path

from rebuild import FIELD, HERE, Node, Object, SPEC, compare

node = Node()
base = SPEC['crates'][0]
hl = next(c for c in SPEC['crates'] if c['name'] == 'hl_many')
want = {}
for f in SPEC['functions']:
    want.setdefault(re.sub('many_iters|many|one', 'many', f['user']), []).extend(int(x, 16) for x in f['targets'])
for units in (1, 2, 4, 8, 16, 64):
    for cfg in ([], ['--cfg=iters']):
        with tempfile.TemporaryDirectory() as tmp:
            flags = ['--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '--crate-type=rlib', f'-Ccodegen-units={units}']
            for name, source, opts, ext in (('base', 'base.rs', base['flags'], []), ('many', 'node.rs', flags + cfg, []),
                                            ('hl_many', 'hl.rs', hl['flags'], ['base', 'many'])):
                cmd = ['rustc', '+1.95.0', *opts, '--crate-name', name, '-L', tmp, '--out-dir', tmp, source]
                for e in ext:
                    cmd += ['--extern', f'{e}={tmp}/lib{e}.rlib']
                subprocess.run(cmd, cwd=HERE / 'probe', check=True, capture_output=True)
            objects = [Object(p.read_bytes()) for p in sorted(Path(tmp).glob('*.rcgu.o'))]
        hit, miss = 0, []
        for user, starts in want.items():
            got = [(o, n) for o in objects for n in o.fn if re.search(user, n)]
            ok = 0
            for start in starts:
                for o, n in got:
                    code, rel = o.function(n)
                    if node.fde[start]['end'] - start == len(code) and compare(
                            code, node.at(start, len(code)), [{k: r[k] for k in FIELD} for r in rel])['relocation_qualified']:
                        ok += 1
                        break
            hit += ok
            if ok < len(starts):
                miss.append(re.search(r'A[0-9]+[a-z]?', user).group() + f' {ok}/{len(starts)}')
        print(f'{units} units{" with iterator users" if cfg else ""}: {hit} of 88 equal; short: {", ".join(miss) or "none"}')
