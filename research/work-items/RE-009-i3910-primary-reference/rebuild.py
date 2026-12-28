"""Extract three reference records from complete Rust codegen groups. No target execution."""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
RC = Path('research/work-items') / 'RE-009-i3910-storage-reference-check'
sys.path.insert(0, str(RC))
import refs  # noqa: E402
spec = importlib.util.spec_from_file_location('reference_verify', RC / 'verify.py')
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)

# Keys bind complete, unplaced STT_FUNC sections, independently of the node operands.
JOBS = (
    (0x1fba100, 'snapshot', 'sibling', '*.rcgu.o.rcgu.o',
     4576, 91, 'aac4bd700e6fa9bcdd2ee64b66638b725360cbd9120a24554d86dddfe38bc5d3'),
    (0x51eb190, 'entry8', 'entry8/primary', 'probe.*rcgu.o',
     1625, 41, 'ba33b7bef717c7914f82c8977be030d12e2bd887f73029c3e5192b9d2b7505ce'),
    (0x5828a30, 'store', 'linked', 'app.*rcgu.o',
     1355, 29, 'd4a13b317f86d44e5f540484576a5bc863dc258ffae32f009037473fb8bfa4b6'),
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def need(ok, message):
    if not ok:
        raise ValueError(message)


def emit(path, rows):
    path.write_text('[\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in rows) + '\n]\n', encoding="utf-8")


def inventory(paths, prefix, log):
    for p in paths:
        data = p.read_bytes()
        log.append(f'{prefix}\t{p.name}\t{len(data)}\t{digest(data)}')


def recover(target, library, record, paths, expected):
    """Revisit the definitions and keep the full candidate set, including non-unique references."""
    start, label, _, _, length, count, sha = expected
    matches = []
    for path in paths:
        obj = refs.uc.Object(path.read_bytes())
        for names, sec, offset, size in obj.functions():
            if size == length and digest(obj.body(sec, offset, size)[0]) == sha:
                matches.append((path, sec, offset, names))
    need(len(matches) == 1, f'{label} root selection {matches}')
    path, sec, offset, names = matches[0]
    group = [p for p in paths if p.name.split('.')[0] == path.name.split('.')[0]]
    build = refs.placer.Build([p.read_bytes() for p in group], library)
    names_by_id = {id(member): source.name for member, source in zip(build.objects, group)}
    obj = build.objects[group.index(path)]
    need(record['symbol'] == refs.plain(sorted(names)[0]), f'{label} compiler symbol')
    need(offset == 0 and len(obj.section(sec)) == length, f'{label} section extent')
    engine = refs.deep.Placer(target.node, build)
    engine.home = (obj, sec, offset, start)
    rels = sorted(obj.relocations(sec).items())
    need(len(rels) == len(record['fields']) == count, f'{label} relocation count')
    candidates = []
    for (at, (kind, index, add)), f in zip(rels, record['fields']):
        delta, compiled = refs.compiled(engine, obj, index, add, engine.home)
        need((at, kind, delta, compiled) == (f['offset'], f['kind'], f['delta'], f['compiled']),
             f'{label} +{at:#x} compiler reference')
        values = sorted(engine.values(obj, kind, index, add))
        value = start + at + target.node.displacement(start + at)
        found = value in values
        need(refs.judge(target, start, dict(f, **{'class': ''}), found) == f['class'],
             f'{label} +{at:#x} resolver disagreement')
        detail = {'offset': at, 'addend': add, 'observed': hex(value - add),
                  'candidates': [hex(v - add) for v in values], 'found': found}
        if 'function' in compiled:
            entry = engine.entry(obj, index, add)
            need(entry, f'{label} +{at:#x} callee')
            symbol, owner, part, pos, size, _ = entry
            detail['binding'] = {
                'unit': names_by_id.get(id(owner), 'rustlib'),
                'sha256': digest(owner.data),
                'section': part, 'value': pos, 'symbol': symbol,
            }
            detail['masked_bodies'] = [hex(v) for v in sorted(target.node.functions_like(owner, part, pos, size))]
        candidates.append(detail)
    return {'start': hex(start), 'unplaced': sha, 'unit': path.name, 'group': len(group),
            'target': digest(target.elf.body(start, length)), 'fields': candidates}


def trials():
    # The unmodified builds and two contextual controls all preserve the same three root digests.
    return [(label, (job[0], job[1], folder, pattern, *job[4:])) for label, job, folder, pattern in (
        ('one-layer', JOBS[0], 'misc/x86_64-unknown-linux-gnu/release/deps', '*.rcgu.o.rcgu.o'),
        ('isolated', JOBS[0], 'isolated', '*.rcgu.o.rcgu.o'),
        ('private', JOBS[2], 'store', 'probe.*rcgu.o'),
        ('guard', JOBS[2], 'guard', 'app.*rcgu.o'),
    )]


def recover_group(args, target, library, job, name, log):
    start, label, subdir, glob, _, _, _ = job
    paths = sorted((args.build / subdir).resolve().glob(glob))
    need(paths, f'{name} missing compiled units')
    inventory(paths, name, log)
    wanted = [start]
    if name in ('snapshot', 'isolated'):
        wanted += [0x2009c20, 0x211eb80, 0x200df20]
    if name == 'store':
        wanted += [0x4e3a980, 0x5af60d0, 0x57e1970, 0x58287c0]
    # Isolate post-LTO units. Never mix programs, controls or pre-LTO objects.
    with tempfile.TemporaryDirectory(dir=args.out) as directory:
        for p in paths:
            (Path(directory) / p.name).symlink_to(p)
        hits = list(refs.windows(directory, target, wanted, library))
    for row in hits:
        row.pop('body')
        row['harness'] = 'RE-009-i3910-primary-reference/' + name
        verify.check(target, row)
    roots = [r for r in hits if r['start'] == hex(start)]
    need(len(roots) == 1, f'{name} reference records {len(roots)}')
    record, = roots
    trace = recover(target, library, record, paths, job)
    children = [r for r in hits if r['start'] != hex(start)]
    print(name, hex(start), len(paths), 'objects', verify.summary([record]))
    print('values', dict(Counter((len(f['candidates']) > 1, f['found']) for f in trace['fields'])))
    return record, trace, children


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('out', type=Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    paths_log = ['group\tunit\tbytes\tsha256']
    sysroot = Path(subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip())
    libs = sorted((sysroot / 'lib/rustlib/x86_64-unknown-linux-gnu/lib').glob('lib*.rlib'))
    inventory([p for p in libs if re.match(r'lib(core|alloc|std|hashbrown|panic_unwind|unwind)-', p.name)],
              'rustlib', paths_log)
    target, library = refs.Target(), refs.placer.library()
    print('node #115', digest(target.elf.data))
    records, extra, children, alternatives = [], [], [], []
    for job in JOBS:
        record, trace, helpers = recover_group(args, target, library, job, job[1], paths_log)
        records.append(record)
        extra.append(trace)
        children.extend(helpers)
    for label, job in trials():
        record, trace, helpers = recover_group(args, target, library, job, label, paths_log)
        alternatives.append({'trial': label, 'record': record, 'trace': trace, 'children': helpers})
    emit(args.out / 'records.json', records)
    emit(args.out / 'candidates.json', extra)
    emit(args.out / 'children.json', children)
    emit(args.out / 'trials.json', alternatives)
    (args.out / 'compiler.tsv').write_text('\n'.join(paths_log) + '\n', encoding="utf-8")
    print('PASS', verify.summary(records))


if __name__ == '__main__':
    main()
