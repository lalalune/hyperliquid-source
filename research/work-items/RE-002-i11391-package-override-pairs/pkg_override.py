#!/usr/bin/env python3
"""RE-002 #11391 node #115: does a per-package profile override explain the tokio raw::dealloc shapes?

Builds the RE-002-i11389-tokio-dealloc-cgu4 harness (tokio 1.53.1, 19 F<N> futures and O1, all spawned from the
binary crate hl_tcell_bin) with Cargo `--config profile.release...` overrides that change one package's setting at a
time, keeps every post-ThinLTO object (-C save-temps), and extracts every tokio::runtime::task::raw::dealloc body
with the crate of the codegen module that holds it. Each body is compared (tools/byte_progress.compare, relocation
masks) with the #115 FDEs of the same length listed in RE-002-i11391-codegen-units-sweep/tokio_dealloc_check.py.

  --build OUT     one fresh CARGO_TARGET_DIR per variant under OUT (an existing one is refused); nothing is executed
  --collect OUT   extract bodies from OUT and write variants.json + bodies.bin (distinct bodies) into this packet
  --compare OUT2  an independent second build set must reproduce every recorded per-crate body set
Static only: the captured node binary is read, never executed.
"""
import glob, hashlib, json, os, re, shutil, subprocess, sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-i11389-tokio-dealloc-cgu4'))
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-i11391-codegen-units-sweep'))
HERE = Path(__file__).resolve().parent
HARNESS = ROOT / 'research/work-items/RE-002-i11389-tokio-dealloc-cgu4/harness'
PATTERN = r'tokio7runtime4task3raw7dealloc'
BOX_DROP_SYM = 'Box$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop'

# Global [profile.release] of the harness: opt-level 3, overflow checks, thin LTO; codegen-units is set per variant.
# Each variant changes exactly one thing against the control with the same global value.
VARIANTS = {
    'g4':           {'global_cgu': 4, 'config': []},
    'g16':          {'global_cgu': 16, 'config': []},
    'g1':           {'global_cgu': 1, 'config': []},
    'g4-tokio16':   {'global_cgu': 4, 'config': ['profile.release.package.tokio.codegen-units=16']},
    'g16-tokio4':   {'global_cgu': 16, 'config': ['profile.release.package.tokio.codegen-units=4']},
    'g16-tokio1':   {'global_cgu': 16, 'config': ['profile.release.package.tokio.codegen-units=1']},
    'g4-deps16':    {'global_cgu': 4, 'config': ['profile.release.package."*".codegen-units=16']},
    'g16-bin4':     {'global_cgu': 16, 'config': ['profile.release.package.hl_tcell_bin.codegen-units=4']},
    'g4-bin16':     {'global_cgu': 4, 'config': ['profile.release.package.hl_tcell_bin.codegen-units=16']},
    'g16-bin1':     {'global_cgu': 16, 'config': ['profile.release.package.hl_tcell_bin.codegen-units=1']},
    'g4-tokio-o2':  {'global_cgu': 4, 'config': ['profile.release.package.tokio.opt-level=2']},
    'g4-bin-o2':    {'global_cgu': 4, 'config': ['profile.release.package.hl_tcell_bin.opt-level=2']},
    # Second group: which settings of the instantiating crate give the 230-byte body that g4-bin-o2 produces?
    'g16-bin-o2':   {'global_cgu': 16, 'config': ['profile.release.package.hl_tcell_bin.opt-level=2']},
    'g1-bin-o2':    {'global_cgu': 1, 'config': ['profile.release.package.hl_tcell_bin.opt-level=2']},
    'g4-bin-os':    {'global_cgu': 4, 'config': ['profile.release.package.hl_tcell_bin.opt-level="s"']},
    'g4-bin-o1':    {'global_cgu': 4, 'config': ['profile.release.package.hl_tcell_bin.opt-level=1']},
    **{f'g{n}': {'global_cgu': n, 'config': []} for n in (2, 3, 5, 6, 8, 12, 24, 32, 64, 128, 256)},
    # Third group: more spawned future types in the same crate at a fixed unit count (extra F<N> spawns appended).
    **{f'g{n}-x{k}': {'global_cgu': n, 'config': [], 'extra_futures': k}
       for n, k in ((16, 60), (16, 140), (16, 300), (4, 60), (32, 300), (64, 300), (1, 60), (2, 60))},
    # Fourth group: fewer spawned future types (only the first k spawn lines of main kept).
    **{f'g{n}-k{k}': {'global_cgu': n, 'config': [], 'keep_futures': k}
       for n, k in ((16, 2), (16, 5), (16, 10), (32, 2), (8, 5), (4, 5), (256, 2))},
    # Fifth group (lane i11388 candidate, PR #12358): a lowered LLVM inline threshold for every crate.
    **{f'g{n}-it{t}': {'global_cgu': n, 'config': [], 'rustflags': f'-C llvm-args=-inline-threshold={t}'}
       for n, t in ((16, 180), (4, 180), (16, 225), (16, 120))},
    'g16-x60-it180': {'global_cgu': 16, 'config': [], 'extra_futures': 60,
                      'rustflags': '-C llvm-args=-inline-threshold=180'},
}
EXISTING_N = (9, 13, 14, 18, 23, 28, 42, 49, 62, 80, 114, 116, 147, 291, 415, 507, 573, 660, 1534)


def keep_futures(main_rs, k):
    """Keep only the first k `drop(rt.spawn(...))` lines of main."""
    out, seen = [], 0
    for line in main_rs.read_text().splitlines(keepends=True):
        if line.lstrip().startswith('drop(rt.spawn('):
            seen += 1
            if seen > k: continue
        out.append(line)
    main_rs.write_text(''.join(out))


def add_futures(main_rs, k):
    """Append k spawns of F<N> for the first k unused N >= 2 before the closing brace of main."""
    extra = [n for n in range(2, 2000) if n not in EXISTING_N][:k]
    lines = ''.join(f'    drop(rt.spawn(F::<{n}>(D(n), [n; {n}])));\n' for n in extra)
    text = main_rs.read_text()
    assert text.endswith('}\n')
    main_rs.write_text(text[:-2] + lines + '}\n')


def build(out):
    out = Path(out).resolve()
    print(subprocess.run(['rustc', '-V'], capture_output=True, text=True).stdout.strip())
    for v, spec in VARIANTS.items():
        t = out / v
        if t.exists():
            print(v, 'exists, kept'); continue
        src = out / 'src' / v
        shutil.copytree(HARNESS, src)
        if spec.get('extra_futures'): add_futures(src / 'src/main.rs', spec['extra_futures'])
        if spec.get('keep_futures'): keep_futures(src / 'src/main.rs', spec['keep_futures'])
        cfg = []
        for c in spec['config']: cfg += ['--config', c]
        env = dict(os.environ, CARGO_TARGET_DIR=str(t), RUSTFLAGS=' '.join(['-C save-temps', spec.get('rustflags', '')]).strip(),
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(spec['global_cgu']))
        r = subprocess.run(['cargo', 'build', '--release', '--locked', '--offline', *cfg], cwd=src, env=env,
                           capture_output=True, text=True)
        print(v, 'exit', r.returncode, r.stderr.strip().splitlines()[-1:])
        if r.returncode: print(r.stderr[-3000:]); sys.exit(1)


def extract(target):
    from build import obj_functions  # RE-002-i11389-tokio-dealloc-cgu4/build.py
    objs = sorted(glob.glob(str(Path(target) / 'release/deps/hl_tcell_bin-*.rcgu.o')))
    assert objs, f'no codegen unit objects in {target}'
    out, modules = [], Counter()
    for o in objs:
        name = Path(o).name                     # hl_tcell_bin-<hash>.<crate>.<hash>-cgu.<n>.rcgu.o
        crate = re.sub(r'-[0-9a-f]{16}$', '', name.split('.')[1])
        modules[crate] += 1
        for sym, (body, rels) in obj_functions(Path(o).read_bytes(), PATTERN).items():
            out.append({'symbol': sym, 'module_crate': crate, 'object': name.split('-', 1)[1],
                        'body': body, 'relocations': rels})
    return out, dict(modules)


def shape(b):
    box = any(BOX_DROP_SYM in r['symbol'] for r in b['relocations'])
    return f"{len(b['body'])}{'+box-call' if box else ''}"


def collect(out):
    from byte_progress import compare
    import tokio_dealloc_check as tdc
    sys.path.insert(0, str(ROOT / 'tools'))
    import unwind_compare_115 as u
    img = u.load_target()
    shapes = tdc.SHAPES
    by_len = {}
    for s0, f in img.fdes.items():
        by_len.setdefault(f['end'] - s0, []).append(s0)
    qcache = {}
    blob, index, variants = b'', {}, {}
    for v, spec in VARIANTS.items():
        bodies, modules = extract(Path(out) / v)
        rows = []
        for b in bodies:
            h = hashlib.sha256(b['body']).hexdigest()
            if h not in index:
                index[h] = {'offset': len(blob), 'length': len(b['body']),
                            'relocations': [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')}
                                            for r in b['relocations']]}
                blob += b['body']
            if h not in qcache:   # every complete #115 FDE of the body's length, under relocation masks
                n = len(b['body'])
                qcache[h] = sorted(s for s in by_len.get(n, [])
                                   if compare(b['body'], img.body(s, n), b['relocations'])['relocation_qualified'])
            q = [hex(s) for s in qcache[h]]
            rows.append({'symbol': b['symbol'], 'module_crate': b['module_crate'], 'shape': shape(b),
                         'body_sha256': h, 'qualified_115': q,
                         'qualified_115_listed_shape': [x for x in q if int(x, 16) in shapes.get(len(b['body']), [])]})
        variants[v] = {
            'global_codegen_units': spec['global_cgu'], 'config': spec['config'],
            'extra_futures': spec.get('extra_futures', 0), 'keep_futures': spec.get('keep_futures'),
            'extra_rustflags': spec.get('rustflags'),
            'objects_by_crate': modules,
            'dealloc_bodies': len(rows),
            'module_crates_holding_dealloc': dict(Counter(r['module_crate'] for r in rows)),
            'shapes': dict(sorted(Counter(r['shape'] for r in rows).items())),
            'qualified_115_windows': sorted({a for r in rows for a in r['qualified_115']}, key=lambda x: int(x, 16)),
            'body_set_sha256_by_crate': {c: hashlib.sha256(''.join(sorted(r['body_sha256'] for r in rows
                                                                          if r['module_crate'] == c)).encode()).hexdigest()
                                         for c in sorted({r['module_crate'] for r in rows})},
            'shapes_by_crate': {c: dict(sorted(Counter(r['shape'] for r in rows if r['module_crate'] == c).items()))
                                for c in sorted({r['module_crate'] for r in rows})},
            'bodies': sorted(rows, key=lambda r: r['symbol']),
        }
        print(f"{v:12} cgu={spec['global_cgu']:<3} {spec['config']} shapes={variants[v]['shapes_by_crate']} "
              f"q115={len(variants[v]['qualified_115_windows'])} "
              f"sets={ {c: x[:10] for c, x in variants[v]['body_set_sha256_by_crate'].items()} }")
    (HERE / 'bodies.bin').write_bytes(blob)
    rustc = subprocess.run(['rustc', '-V'], capture_output=True, text=True).stdout.strip()
    doc = {'schema': 're002-i11391-package-override-pairs/v1', 'rustc': rustc,
           'target_sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301',
           'harness': str(HARNESS.relative_to(ROOT)), 'bodies_bin_sha256': hashlib.sha256(blob).hexdigest(),
           'distinct_bodies': index, 'variants': variants}
    (HERE / 'variants.json').write_text(json.dumps(doc, indent=1) + '\n')


def compare_rebuild(out2):
    """An independent second build set must give the recorded per-crate body sets of every variant."""
    doc = json.loads((HERE / 'variants.json').read_text())
    for v, rec in doc['variants'].items():
        bodies, _ = extract(Path(out2) / v)
        got = {c: hashlib.sha256(''.join(sorted(hashlib.sha256(b['body']).hexdigest() for b in bodies
                                                if b['module_crate'] == c)).encode()).hexdigest()
               for c in sorted({b['module_crate'] for b in bodies})}
        assert got == rec['body_set_sha256_by_crate'], (v, got)
        print(v, 'rebuild equal', {c: x[:10] for c, x in got.items()})


if __name__ == '__main__':
    if sys.argv[1] == '--build': build(sys.argv[2])
    elif sys.argv[1] == '--collect': collect(sys.argv[2])
    elif sys.argv[1] == '--compare': compare_rebuild(sys.argv[2])
    else: sys.exit(__doc__)
