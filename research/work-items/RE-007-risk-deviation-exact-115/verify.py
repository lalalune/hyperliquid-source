"""RE-007 #3916. Whole-extent comparison of the reference-oracle evaluator 0x366e7a0. MIT.

Builds evaluate.rs with the books, tracker and fixtures sources of
RE-007-risk-deviation-115 and applies that packet's checks to the complete FDE.
"""
from concurrent.futures import ThreadPoolExecutor
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-007-risk-deviation-115'
spec = importlib.util.spec_from_file_location('deviation', BASE / 'verify.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
SHARED = ('books.rs', 'tracker.rs', 'fixtures.rs')
MUTATIONS = [
    ('deviation(stored, px) < threshold', 'deviation(stored, px) <= threshold'),
    ('tag: 100', 'tag: 104'),
    ('0.05', '0.01'),
    ('== 2 && active', '== 2 || active'),
    ('px != 0 && stored != 0', 'px == 0 && stored != 0'),
    ('(active, 12)', '(active, 11)'),
]


def build(out, mutation=None):
    """Returns the objects, or None when the fixtures reject a changed source."""
    out.mkdir()
    for name in SHARED:
        shutil.copyfile(BASE / name, out / name)
    source = (HERE / 'evaluate.rs').read_text()
    if mutation:
        base.require(source.count(mutation[0]) == 1, 'control site')
        source = source.replace(*mutation)
    (out / 'evaluate.rs').write_text(source)
    for cmd in base.COMMANDS:
        subprocess.run(cmd.split(), cwd=out, check=True)
    run = subprocess.run(['./evaluate'], cwd=out, capture_output=True, text=True)
    if mutation:
        base.require(run.returncode != 0 and 'panicked' in run.stderr, f'accepted {mutation}')
        return None
    base.require(run.returncode == 0 and run.stdout == base.EXPECTED, 'offline fixtures')
    return base.symbols(out)


def main():
    im = base.Image(base.NODE.read_bytes())
    sources = {str(p.relative_to(base.ROOT)): base.sha(p.read_bytes())
               for p in [HERE / 'evaluate.rs', *(BASE / n for n in SHARED)]}
    print('RE-007-risk-deviation-exact-115 #3916', base.SHA)
    print(*base.COMMANDS, './evaluate', sep='\n')
    print('inputs', sources)
    with tempfile.TemporaryDirectory(dir=base.ROOT / 'work') as td, ThreadPoolExecutor(4) as pool:
        jobs = [pool.submit(build, Path(td) / f'b{i}', m) for i, m in enumerate([None, None, *MUTATIONS])]
        one, two, *_ = [j.result() for j in jobs]
        base.check_linked(Path(td) / 'b0', one)
        src, row = base.checked(im, base.EVAL, *one['evaluate'], 0, one)
        with contextlib.redirect_stdout(io.StringIO()):
            again = base.checked(im, base.EVAL, *two['evaluate'], 0, two)
        base.require(again == (src, row), 'clean rebuild')
    base.require(row['relocation_qualified'], 'whole extent')
    print(base.EXPECTED, end='')
    print('two clean builds agree')
    for m in MUTATIONS:
        print('fixtures reject', m)
    record = dict(target_sha256=base.SHA, sources=sources, commands=base.COMMANDS,
                  fixtures=base.EXPECTED, records=[row])
    for name, blob in {'evaluate.bin': src,
                       'records.json': (json.dumps(record, indent=2, sort_keys=True) + '\n').encode()}.items():
        if '--write' in sys.argv:
            (HERE / name).write_bytes(blob)
        base.require((HERE / name).read_bytes() == blob, name)
        print(name, base.sha(blob))


if __name__ == '__main__':
    main()
