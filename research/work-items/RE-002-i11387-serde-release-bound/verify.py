#!/usr/bin/env python3
"""RE-002 #11387: bound the serde / serde_core / serde_derive release of node #115.

MIT. Static and offline. Re-derives every claim in records.json from the pinned
#115 binary and the vendored sources in this repository:

1. the panic `Location` descriptors whose path is under z_vendor/serde_core/ and
   z_vendor/serde/ (VA, file, line, column) and how each in-tree release fits them;
2. the exact-version lockstep pins between serde, serde_core and serde_derive;
3. the 1.0.228 -> 1.0.229 source changes (non-comment, non-metadata lines);
4. that #115 contains none of the release-bearing strings the two releases
   would emit differently (`__private228`/`__private229`, versioned dirs);
5. the recorded probe build comparison (harness-result.json) and its control.

`--write` regenerates records.json; `--rebuild` also reruns harness.py (offline
cargo builds under work/) and requires its digests to equal the recorded ones.
Exit status is non-zero on any mismatch; corruption controls run every time.
"""
import copy
import difflib
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DATA_OBJECTS = ROOT / 'research/work-items/RE-002-node115-data-objects'
sys.path.insert(0, str(DATA_OBJECTS))
import partition  # noqa: E402
import scan  # noqa: E402
from versions import token_starts  # noqa: E402

TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCES = {
    'serde_core': {
        '1.0.228': 'src/node115-db/vendor/serde_core-1.0.228',
        '1.0.229': 'src/node-runtime/vendor/serde_core-1.0.229',
        '1.0.230': 'src/node115-l1-block-number-precompile/vendor/serde_core-1.0.230',
    },
    'serde': {
        '1.0.228': 'src/node115-db/vendor/serde-1.0.228',
        '1.0.229': 'src/node-runtime/vendor/serde-1.0.229',
    },
    'serde_derive': {
        '1.0.228': 'src/node115-db/vendor/serde_derive-1.0.228',
        '1.0.229': 'src/node-runtime/vendor/serde_derive-1.0.229',
        '1.0.230': 'src/node115-l1-block-number-precompile/vendor/serde_derive-1.0.230',
    },
}
ABSENT_STRINGS = ['__private2', 'serde-1.0.', 'serde_core-1.0.', 'serde_derive', 'serde::__private',
                  'serde_core::__private']
PRESENT_STRINGS = ['z_vendor/serde/', 'z_vendor/serde_core/']


def sha(data):
    return hashlib.sha256(data).hexdigest()


def locations(node):
    """Every 24-byte Location in .data.rel.ro whose path is under z_vendor/serde{,_core}/."""
    part = partition.Partition(node, {'refs': [], 'tables': [], 'funcs': []})
    rel, out = node.relocations(), []
    lo, hi = part.spans['.data.rel.ro']
    for slot in range(lo, hi - 23, 8):
        if slot in rel and part.location(slot, hi) == 24:
            path_va = rel[slot][2]
            length = struct.unpack('<Q', node.read(slot + 8, 8))[0]
            path = node.read(path_va, length).decode()
            m = re.search(r'z_vendor/(serde|serde_core)/(.*)', path)
            if m:
                line, column = struct.unpack('<II', node.read(slot + 16, 8))
                out.append({'directory': m[1], 'descriptor_va': hex(slot), 'path_va': hex(path_va),
                            'path': path, 'file': m[2], 'line': line, 'column': column})
    return sorted(out, key=lambda r: (r['directory'], r['file'], r['line'], r['column'], r['descriptor_va']))


def unique(rows):
    """One row per distinct (file, line, column); several descriptors can share one."""
    seen = {}
    for r in rows:
        seen.setdefault((r['file'], r['line'], r['column']), r)
    return [seen[k] for k in sorted(seen)]


def source_line(root, file, line):
    lines = (ROOT / root / file).read_text(encoding='utf8').split('\n')
    return lines[line - 1] if 0 < line <= len(lines) else None


def fits(locs, sources):
    """Per directory and release: which target positions have a token start (versions.py rule)."""
    out = {}
    for directory in ('serde_core', 'serde'):
        rows = unique(r for r in locs if r['directory'] == directory)
        out[directory] = {}
        for release, root in SOURCES[directory].items():
            bad = []
            for r in rows:
                text = source_line(root, r['file'], r['line'])
                if text is None or not token_starts(text, r['column']):
                    bad.append(f"{r['file']}:{r['line']}:{r['column']}")
            out[directory][release] = {'descriptors': sum(r['directory'] == directory for r in locs),
                                       'positions': len(rows), 'fitting': len(rows) - len(bad),
                                       'failing': bad, 'fits_all': not bad}
    return out


def shift(locs):
    """Is each serde_core statement at the target line in 1.0.229 found one line earlier in 1.0.230?"""
    rows = []
    for r in unique(x for x in locs if x['directory'] == 'serde_core'):
        a = source_line(SOURCES['serde_core']['1.0.229'], r['file'], r['line'])
        a228 = source_line(SOURCES['serde_core']['1.0.228'], r['file'], r['line'])
        b_same = source_line(SOURCES['serde_core']['1.0.230'], r['file'], r['line'])
        b_prev = source_line(SOURCES['serde_core']['1.0.230'], r['file'], r['line'] - 1)
        rows.append({'position': f"{r['file']}:{r['line']}:{r['column']}",
                     'text_1.0.228_equals_1.0.229': a228 == a,
                     'text_1.0.229': a.strip(),
                     'text_1.0.230_same_line_equal': b_same == a,
                     'text_1.0.230_previous_line_equal': b_prev == a})
    return rows


def lockstep():
    out = {}
    for crate in ('serde', 'serde_core'):
        for release, root in SOURCES[crate].items():
            text = (ROOT / root / 'Cargo.toml').read_text()
            pins = {}
            for m in re.finditer(r'\[(?:target\.[^\]]*\.)?dependencies\.(serde_core|serde_derive)\]\n'
                                 r'version = "([^"]+)"', text):
                pins[m[1]] = m[2]
            out[f'{crate} {release}'] = pins
    return out


def code_lines(path):
    """Source lines without comments and blank lines, for a change census."""
    out, in_block = [], False
    for line in path.read_text(encoding='utf8').split('\n'):
        stripped = line.strip()
        if in_block:
            if '*/' in stripped:
                in_block = False
            continue
        if stripped.startswith('/*'):
            if '*/' not in stripped[2:]:
                in_block = True
            continue
        if not stripped or stripped.startswith('//'):
            continue
        out.append(line.rstrip())
    return out


def changes(crate, a='1.0.228', b='1.0.229'):
    ra, rb = ROOT / SOURCES[crate][a] / 'src', ROOT / SOURCES[crate][b] / 'src'
    files = sorted({p.relative_to(ra).as_posix() for p in ra.rglob('*.rs')} |
                   {p.relative_to(rb).as_posix() for p in rb.rglob('*.rs')})
    changed, total = {}, 0
    for f in files:
        la = code_lines(ra / f) if (ra / f).exists() else []
        lb = code_lines(rb / f) if (rb / f).exists() else []
        delta = [d for d in difflib.unified_diff(la, lb, n=0, lineterm='')
                 if d[:1] in '+-' and d[:3] not in ('+++', '---')]
        if delta:
            changed[f] = {'changed_lines': len(delta), 'sha256': sha('\n'.join(delta).encode())}
            total += len(delta)
    return {'files_compared': len(files), 'files_changed': len(changed), 'changed_code_lines': total,
            'by_file': changed}


def strings(data):
    return {'absent': {s: data.count(s.encode()) for s in ABSENT_STRINGS},
            'present': {s: data.count(s.encode()) for s in PRESENT_STRINGS}}


def harness_summary(doc):
    out = {'rustc': doc['rustc'], 'release_pair': doc['release_pair'], 'mutation_control': doc['mutation_control'],
           'builds': {}}
    for name, b in sorted(doc['builds'].items()):
        out['builds'][name] = {
            'lock_packages': b['lock_packages'],
            'function_bodies': b['functions'], 'typed_functions': b['typed_functions'],
            'aliases': len(b['aliases']), 'constants': len(b['constant_digests']),
            'function_digests_sha256': sha(json.dumps(b['function_digests'], sort_keys=True).encode()),
            'constant_digests_sha256': sha(json.dumps(b['constant_digests']).encode()),
            'aliases_sha256': sha(json.dumps(b['aliases'], sort_keys=True).encode()),
            'expanded_sha256': b['expanded_sha256'], 'expanded_normalised_sha256': b['expanded_normalised_sha256'],
            'asm_raw_sha256': b['asm_raw_sha256'], 'asm_normalised_sha256': b['asm_normalised_sha256'],
        }
    return out


def measure():
    node = scan.Node()
    data = node.data
    if sha(data) != TARGET_SHA256:
        raise SystemExit('not node #115')
    locs = locations(node)
    doc = json.loads((HERE / 'harness-result.json').read_text())
    return {
        'target_sha256': TARGET_SHA256,
        'locations': locs,
        'fits': fits(locs, SOURCES),
        'serde_core_line_shift': shift(locs),
        'lockstep_pins': lockstep(),
        'source_changes_1.0.228_to_1.0.229': {c: changes(c) for c in ('serde', 'serde_core', 'serde_derive')},
        'target_strings': strings(data),
        'harness': harness_summary(doc),
        'harness_result_sha256': sha((HERE / 'harness-result.json').read_bytes()),
    }


def judge(m):
    """The claims, as predicates over a measurement. Returns a list of failures."""
    bad = []
    core = [r for r in m['locations'] if r['directory'] == 'serde_core']
    facade = [r for r in m['locations'] if r['directory'] == 'serde']
    counts = (len(core), len(unique(core)), len(facade), len(unique(facade)))
    if counts != (38, 13, 28, 11):
        bad.append(f'location descriptor/position counts {counts} != (38, 13, 28, 11)')
    f = m['fits']
    for rel in ('1.0.228', '1.0.229'):
        if not f['serde_core'][rel]['fits_all'] or not f['serde'][rel]['fits_all']:
            bad.append(f'{rel} does not fit every position')
    if f['serde_core']['1.0.230']['fits_all'] or len(f['serde_core']['1.0.230']['failing']) != 3:
        bad.append('serde_core 1.0.230 not rejected by exactly three positions')
    rows = m['serde_core_line_shift']
    if not all(r['text_1.0.228_equals_1.0.229'] for r in rows):
        bad.append('1.0.228 and 1.0.229 differ at a target position')
    shifted = [r for r in rows if r['position'].startswith('src/ser/impls.rs')]
    if len(shifted) != 9 or not all(r['text_1.0.230_previous_line_equal'] and not r['text_1.0.230_same_line_equal']
                                    for r in shifted):
        bad.append('ser/impls.rs positions are not a uniform one-line shift in 1.0.230')
    pins = m['lockstep_pins']
    for rel in ('1.0.228', '1.0.229'):
        if pins.get(f'serde {rel}', {}).get('serde_core') != f'={rel}':
            bad.append(f'serde {rel} does not pin serde_core ={rel}')
    for rel in ('1.0.228', '1.0.229', '1.0.230'):
        if pins.get(f'serde_core {rel}', {}).get('serde_derive') != f'={rel}':
            bad.append(f'serde_core {rel} does not pin serde_derive ={rel}')
    if any(m['target_strings']['absent'].values()):
        bad.append(f"release-bearing strings present: {m['target_strings']['absent']}")
    if not all(m['target_strings']['present'].values()):
        bad.append('z_vendor serde paths missing')
    h = m['harness']
    pair, control = h['release_pair'], h['mutation_control']
    if h['rustc'] != 'rustc 1.95.0 (59807616e 2026-04-14)':
        bad.append('probe compiler is not the #115 rustc 1.95.0')
    if not (pair['function_sets_equal'] and pair['constant_sets_equal'] and pair['alias_maps_equal']
            and not pair['differing_functions']):
        bad.append('release pair codegen differs')
    if pair['expanded_normalised_equal'] or pair['expanded_normalised_diff_lines'] != 50:
        bad.append('expected 50-line derive expansion difference not recorded')
    in_place = [x for x in control['differing_functions'] if 'serde_probe' in x and 'in_place_' in x]
    if control['function_sets_equal'] or len(in_place) != 5 or any('in_place_vec' in x for x in in_place):
        bad.append('mutation control not detected in exactly the five seq_impl! in-place functions')
    b = h['builds']
    if b['1.0.228']['function_digests_sha256'] != b['1.0.229']['function_digests_sha256']:
        bad.append('function digest maps differ')
    return bad


def controls(m):
    """Corruptions that judge() must reject."""
    def moved_line(x):
        for r in x['locations']:
            if r['directory'] == 'serde_core' and r['file'] == 'src/ser/impls.rs':
                r['line'] -= 1
        x['fits'] = fits(x['locations'], SOURCES)
        x['serde_core_line_shift'] = shift(x['locations'])

    def private_string(x):
        x['target_strings']['absent']['__private2'] = 1

    def pin(x):
        x['lockstep_pins']['serde 1.0.229']['serde_core'] = '=1.0.228'

    def codegen(x):
        x['harness']['release_pair']['differing_functions'] = ['_RNvCsX_11serde_probe12in_place_vec']

    def blind_control(x):
        x['harness']['mutation_control']['differing_functions'] = []
        x['harness']['mutation_control']['function_sets_equal'] = True

    def dropped_location(x):
        x['locations'] = [r for r in x['locations'] if r['line'] != 838]

    def compiler(x):
        x['harness']['rustc'] = 'rustc 1.94.0'

    results = {}
    for name, fn in [('serde_core positions moved one line up (1.0.230 numbering)', moved_line),
                     ('versioned __private module string in target', private_string),
                     ('serde 1.0.229 pins another serde_core', pin),
                     ('release pair codegen difference', codegen),
                     ('mutation control not detected', blind_control),
                     ('one target Location dropped', dropped_location),
                     ('different probe compiler', compiler)]:
        x = copy.deepcopy(m)
        fn(x)
        results[name] = bool(judge(x))
    return results


def main():
    if '--rebuild' in sys.argv:
        out = subprocess.run([sys.executable, str(HERE / 'harness.py')], check=True, capture_output=True).stdout
        fresh = harness_summary(json.loads(out))
        recorded = harness_summary(json.loads((HERE / 'harness-result.json').read_text()))
        if fresh != recorded:
            raise SystemExit('rebuilt harness summary differs from harness-result.json')
        print('rebuild: harness summary equal to recorded')
    m = measure()
    m['corruption_controls'] = controls(m)
    if '--write' in sys.argv:
        (HERE / 'records.json').write_text(json.dumps(m, indent=1, sort_keys=True) + '\n')
    recorded = json.loads((HERE / 'records.json').read_text())
    failures = judge(m)
    if recorded != m:
        failures.append('records.json differs from re-derived measurement')
    if not all(m['corruption_controls'].values()):
        failures.append(f"corruption control accepted: {m['corruption_controls']}")
    for line in failures:
        print('FAIL', line)
    f = m['fits']
    print(f"serde_core positions {f['serde_core']['1.0.228']['positions']}: "
          f"1.0.228 {f['serde_core']['1.0.228']['fitting']}, 1.0.229 {f['serde_core']['1.0.229']['fitting']}, "
          f"1.0.230 {f['serde_core']['1.0.230']['fitting']}; serde positions {f['serde']['1.0.228']['positions']}")
    pair = m['harness']['release_pair']
    print(f"probe 1.0.228 vs 1.0.229: functions equal={pair['function_sets_equal']} "
          f"constants equal={pair['constant_sets_equal']} aliases equal={pair['alias_maps_equal']}; "
          f"derive expansion differs in {pair['expanded_normalised_diff_lines']} lines")
    print(f"corruption controls rejected: {sum(m['corruption_controls'].values())}/{len(m['corruption_controls'])}")
    if failures:
        raise SystemExit(1)
    print('OK')


if __name__ == '__main__':
    main()
