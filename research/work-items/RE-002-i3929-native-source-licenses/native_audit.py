"""Licence evidence for the C, C++ and assembly sources bundled in vendored crates (#3929, RR-05).

    native_audit.py --record OUT   read the dependency lists from build.sh OUT, write compiled.json
    native_audit.py --write        classify every bundled native file, write native.json
    native_audit.py                recompute and compare with native.json

A file is classified by the licence wording in its first 8,000 bytes. Without such wording it is covered by the
nearest licence file above it. "compiled" means that a compiler command of build.sh read the file. Run from the
repository root. This is text evidence, not legal advice.
"""
import collections, hashlib, json, os, re, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATES = ('hl-node', 'rocksdb-checkpoint', 'node115-risk-spot-keyed-refresh')
NATIVE = re.compile(r'\.(c|cc|cpp|cxx|h|hh|hpp|S|s|asm|inc|inl|c\.in|h\.in|hh\.in)$')
WORDS = [(name, re.compile(text, re.S)) for name, text in (
    ('GPL', r'GNU\s+(\S+\s+)?General\s+Public|GPL'),
    ('Apache-2.0', r'Apache\s+(License|2\.0)|APACHEv2'),
    ('BSD', r'Redistribution\s+and\s+use\s+in\s+source\s+and\s+binary|BSD-style|BSD[ -][23]|BSD License'),
    ('MIT', r'Permission\s+is\s+hereby\s+granted,\s+free\s+of\s+charge|MIT\s+(software\s+)?license'),
    ('Zlib', r"provided\s+'as-is'|see\s+(copyright\s+notice\s+in\s+)?zlib\.h|see\s+copyright\s+notice"),
    ('public domain', r'public\s+domain|disclaims\s+copyright'),
    ('bzip2', r'bzip2/libbzip2|BZIP2 LICENSE'))]
TREE = re.compile(r'(licen[sc]e|copying|copyright)', re.I)


def tracked():
    names = subprocess.check_output(['git', 'ls-files', '-z', 'src'], cwd=ROOT).decode().split('\0')
    return sorted(n for n in names if '/vendor/' in n)


def crate(path):
    i = path.index('/vendor/') + 8
    return path[:path.index('/', i)]


def words(text):
    return [name for name, pattern in WORDS if pattern.search(text)]


def record(out):
    files = set(tracked()); used = {}; unmapped = collections.defaultdict(set); commands = {}
    jemalloc = next(crate(f) for f in files if '/vendor/tikv-jemalloc-sys-' in f)
    for name in CRATES:
        seen = set(); lists = sorted((Path(out) / name).glob('*.d')); commands[name] = len(lists)
        for item in lists:
            cwd, rest = item.read_text().split('\n', 1)
            for line in rest.replace('\\\n', ' ').split('\n'):
                for word in (line.split(':', 1)[1].split() if ':' in line else ()):
                    full = os.path.normpath(os.path.join(cwd[4:], word))
                    if not full.startswith(str(ROOT) + '/'): continue  # toolchain and libc headers
                    path = os.path.relpath(full, ROOT)
                    built = re.search(r'/tikv-jemalloc-sys-[0-9a-f]{16}/out/build/(.*)', path)
                    if built:  # the build script copies jemalloc, then configure writes headers from templates
                        choices = [f'{jemalloc}/jemalloc/{built[1]}', f'{jemalloc}/jemalloc/{built[1]}.in']
                        path = next((c for c in choices if c in files), path)
                    if path in files: seen.add(path)
                    else: unmapped[name].add(re.sub(r'.*/(release/build/[^/]*)-[0-9a-f]{16}/', r'\1/', path))
        used[name] = sorted(seen)
    doc = {'schema_version': 1, 'commands': commands, 'compiled': used, 'generated': {k: sorted(v) for k, v in unmapped.items()}}
    (HERE / 'compiled.json').write_text(json.dumps(doc, indent=1) + '\n')
    print({k: len(v) for k, v in used.items()}, 'commands', commands, 'generated', {k: len(v) for k, v in unmapped.items()})


def classify(text, notice):
    found = words(text)
    if found == ['GPL']: return 'GPL wording only'
    if found: return ' + '.join(found)
    return 'no wording; ' + ('covered by tree licence' if notice else 'NO LICENCE FILE')


def audit(read=lambda p: (ROOT / p).read_bytes()):
    files = tracked(); compiled = {p for v in json.loads((HERE / 'compiled.json').read_text())['compiled'].values() for p in v}
    assert compiled <= set(files), sorted(compiled - set(files))[:5]
    notices = collections.defaultdict(list)
    for f in files:
        if TREE.search(os.path.basename(f)) and not NATIVE.search(f) and not f.endswith('.rs'): notices[os.path.dirname(f)].append(f)
    crates, exceptions, used_notices = collections.defaultdict(lambda: collections.defaultdict(collections.Counter)), [], collections.Counter()
    for f in files:
        if not NATIVE.search(f) and f not in compiled: continue
        top, d = crate(f), os.path.dirname(f)
        while d not in notices and len(d) > len(top): d = os.path.dirname(d)
        notice = sorted(notices.get(d, []))
        kind = classify(read(f)[:8000].decode('utf-8', 'replace'), notice)
        state = 'compiled' if f in compiled else 'not compiled'
        crates[top.split('/')[-1]][state][kind] += 1
        if state == 'compiled': used_notices.update(notice)
        if kind == 'GPL wording only' or 'NO LICENCE FILE' in kind: exceptions.append({'path': f, 'class': kind, 'state': state})
    rows = {p: {'sha256': hashlib.sha256(read(p)).hexdigest(), 'wording': words(read(p).decode('utf-8', 'replace')), 'compiled_files': n}
            for p, n in sorted(used_notices.items())}
    return {'schema_version': 1, 'issue': 3929, 'crates': {k: {s: dict(sorted(c.items())) for s, c in sorted(v.items())} for k, v in sorted(crates.items())},
            'exceptions': exceptions, 'licence_files_of_compiled_sources': rows}


def check(doc):
    bad = [e for e in doc['exceptions'] if e['state'] == 'compiled']
    if bad: raise ValueError(f'compiled native sources without a permissive licence: {bad}')


def main():
    if '--record' in sys.argv: return record(sys.argv[sys.argv.index('--record') + 1])
    doc = audit()
    for name, states in doc['crates'].items():
        for state, kinds in states.items(): print(name, '|', state, sum(kinds.values()), kinds)
    print('exceptions', collections.Counter((e['path'].split('/vendor/')[1].split('/')[0], e['class'], e['state']) for e in doc['exceptions']))
    for p, r in doc['licence_files_of_compiled_sources'].items(): print('  ', r['compiled_files'], p.split('/vendor/')[1], r['wording'])
    if '--write' in sys.argv: (HERE / 'native.json').write_text(json.dumps(doc, indent=1) + '\n')
    elif json.loads((HERE / 'native.json').read_text()) != doc: raise ValueError('native.json differs from the tree')
    check(doc)
    print('no compiled native source has GPL wording only or lacks a licence')


if __name__ == '__main__':
    main()
