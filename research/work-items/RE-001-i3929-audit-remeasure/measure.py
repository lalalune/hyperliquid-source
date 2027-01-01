#!/usr/bin/env python3
"""Re-derive the #3929 audit's measured figures for node #115 from committed inputs.

The issue body (reviewed at b7afab2696) quotes gate counts from research/progress.json
and .text/first-party/size-mismatch figures from research/catalogue/byte-coverage.json.
This script applies one fixed method to those files, binds them to the #115 ELF, and
reports where today's tree diverges from the quoted figures.

  measure.py --check             recompute; exact match against measurements.json when
                                 the input digests are unchanged, else print the deltas
  measure.py --write             rewrite measurements.json from the working tree
  measure.py --baseline REV      apply the method to REV's committed inputs (git show)
                                 and require it to reproduce the issue's quoted figures
  measure.py --self-test         negative controls
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PROGRESS = 'research/progress.json'
COVERAGE = 'research/catalogue/byte-coverage.json'
GATES = ('mapped', 'built', 'behavior', 'identity')

# Figures as quoted in the #3929 body, "Reviewed at b7afab2696 (2026-12-17)".
ISSUE_REVISION = 'b7afab2696'
ISSUE_FIGURES = {
    'gates_true': 70, 'gates_total': 92,
    'gates': {'mapped': 23, 'built': 23, 'behavior': 23, 'identity': 1},
    'text_bytes': 83719936, 'text_compared_bytes': 55178039, 'text_raw_equal_bytes': 53154109,
    'extent_mismatch_windows': 14,
    'first_party_windows': 16997, 'first_party_compared_bytes': 12970907,
    'first_party_raw_equal_bytes': 12271390,
    'data_windows': 0, 'data_compared_bytes': 0,
}
# The 14 size mismatches named in the issue's "Remaining work" list.
ISSUE_MISMATCHES = [0x2a64130, 0x2b905a0, 0x5ab2680, 0x5ab2e60, 0x5ab5be0, 0x5ab4390, 0x2b788e0,
                    0x2b7a290, 0x4772530, 0x24e5d00, 0x29f9d30, 0x2951bf0, 0x2a15d80, 0x2a17750]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, f'duplicate JSON key {key}')
        out[key] = value
    return out


def loads(data):
    return json.loads(data, object_pairs_hook=unique_object)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def elf_sections(data):
    """Section name -> (type, flags, size) from the ELF64 section header table."""
    require(data[:4] == b'\x7fELF' and data[4] == 2 and data[5] == 1, 'not ELF64 LE')
    shoff, = struct.unpack_from('<Q', data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3a)
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    strtab_off, strtab_size = rows[shstrndx][4], rows[shstrndx][5]
    names = data[strtab_off:strtab_off + strtab_size]
    out = {}
    for name, kind, flags, _addr, _off, size, *_ in rows:
        label = names[name:names.index(b'\0', name)].decode()
        out[label] = (kind, flags, size)
    return out


def target_facts(elf):
    require(sha(elf) == TARGET_SHA256, 'target digest is not #115')
    sections = elf_sections(elf)
    return {'sha256': TARGET_SHA256, 'file_bytes': len(elf), 'text_bytes': sections['.text'][2],
            'section_bytes': {name: sections[name][2] for name in ('.rodata', '.data.rel.ro')}}


def measure(progress, coverage, target):
    """One fixed method; every figure has an explicit denominator in the output."""
    cov_target = coverage['targets']['node115']
    require(cov_target['sha256'] == target['sha256'], 'catalogue target is not #115')
    require(cov_target['text_bytes'] == target['text_bytes'], 'catalogue .text size differs from the ELF')
    require(cov_target['file_bytes'] == target['file_bytes'], 'catalogue file size differs from the ELF')
    comps = progress['components']
    gates = {g: sum(bool(c['gates'][g]) for c in comps.values()) for g in GATES}
    totals = coverage['totals']['node115']
    fp = coverage['components']
    data = coverage.get('data_totals', {}).get('node115', {})
    data_sections = coverage.get('data_sections', {}).get('node115', {})
    mismatches = coverage['extent_mismatches']
    mismatch_starts = {row['start'] for row in mismatches}
    windows_at = {}
    for row in coverage['windows']:
        windows_at.setdefault(row['start'], []).append(row)
    named = []
    for start in ISSUE_MISMATCHES:
        rows = windows_at.get(start, [])
        if start in mismatch_starts:
            state = 'extent-mismatch'
        elif any(r['raw_equal'] for r in rows):
            state = 'raw-equal window'
        elif any(r['relocation_qualified'] for r in rows):
            state = 'relocation-qualified window'
        else:
            state = 'no window'
        named.append({'start': f'0x{start:x}', 'state': state, 'window_ids': sorted(r['id'] for r in rows)})
    by_component = {}
    for row in mismatches:
        by_component[row['component']] = by_component.get(row['component'], 0) + 1
    unwind = coverage.get('unwind_starts', {}).get('node115', {})
    return {
        'gates_true': sum(gates.values()), 'gates_total': len(GATES) * len(comps), 'gates': gates,
        'text_bytes': target['text_bytes'],
        'text_windows': totals['windows'],
        'text_compared_bytes': totals['bytes'], 'text_raw_equal_bytes': totals['raw_equal_bytes'],
        'text_raw_equal_windows': totals['raw_equal_windows'],
        'extent_mismatch_windows': len(mismatches),
        'extent_mismatches_by_component': dict(sorted(by_component.items())),
        'issue_named_mismatches': named,
        'extent_mismatches_not_named_in_issue': sum(row['start'] not in ISSUE_MISMATCHES for row in mismatches),
        'first_party_windows': sum(r['windows'] for r in fp.values()),
        'first_party_compared_bytes': sum(r['bytes'] for r in fp.values()),
        'first_party_raw_equal_bytes': sum(r['raw_equal_bytes'] for r in fp.values()),
        'first_party_windows_by_component': {k: fp[k]['windows'] for k in sorted(fp)},
        'data_windows': data.get('windows', 0), 'data_compared_bytes': data.get('bytes', 0),
        'data_raw_equal_bytes': data.get('raw_equal_bytes', 0),
        'data_sections': {name: {'compared_bytes': row['bytes'], 'windows': row['windows'],
                                 'section_bytes': target['section_bytes'][name]}
                          for name, row in sorted(data_sections.items())},
        'non_text_file_bytes': target['file_bytes'] - target['text_bytes'],
        'unwind_starts_compared': unwind.get('compared_indexed_starts'),
        'unwind_starts_indexed': unwind.get('indexed_starts'),
    }


def registry_drift(coverage):
    """Windows in the sharded registries but not in the committed catalogue, and the reverse."""
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    text = byte_progress.load_registry(ROOT)['windows']
    rows = {w['id']: w for w in text if w.get('comparison_mode') != 'extent-mismatch'}
    ids = {w['id'] for w in text}
    if (ROOT / 'research/data-windows.json').is_file():
        data = byte_progress.load_registry(ROOT, 'research/data-windows.json')
        ids |= {w['id'] for w in data.get('data_windows', [])}
    data_coverage = ROOT / 'research/catalogue/data-coverage.json'  # data rows moved out of COVERAGE
    if data_coverage.is_file():
        coverage = {**coverage, **json.loads(data_coverage.read_text())}
    catalogued = {w['id'] for key in ('windows', 'extent_mismatches', 'data_windows')
                  for w in coverage.get(key, [])}
    pending = ids - catalogued
    return {'registry_not_catalogued': len(pending), 'catalogued_not_registry': len(catalogued - ids),
            # Extent only; the catalogue recompares bodies, this script does not.
            'registry_not_catalogued_text_extent_bytes': sum(
                rows[i]['end'] - rows[i]['start'] for i in pending if i in rows)}


def divergences(figures):
    return {key: {'issue': want, 'now': figures[key]} for key, want in ISSUE_FIGURES.items()
            if figures[key] != want}


def live():
    raw_progress = (ROOT / PROGRESS).read_bytes()
    raw_coverage = (ROOT / COVERAGE).read_bytes()
    target = target_facts((ROOT / TARGET).read_bytes())
    coverage = loads(raw_coverage)
    figures = measure(loads(raw_progress), coverage, target)
    return {'target': target,
            'inputs': {PROGRESS: sha(raw_progress), COVERAGE: sha(raw_coverage)},
            'figures': figures, 'divergences_from_issue': divergences(figures),
            'registry_drift': registry_drift(coverage)}


def git_show(rev, path):
    return subprocess.run(['git', '-C', str(ROOT), 'show', f'{rev}:{path}'], check=True,
                          capture_output=True).stdout


def baseline(rev):
    target = target_facts((ROOT / TARGET).read_bytes())
    figures = measure(loads(git_show(rev, PROGRESS)), loads(git_show(rev, COVERAGE)), target)
    diff = divergences(figures)
    require(not diff, f'method does not reproduce the issue figures at {rev}: {diff}')
    named = {row['start']: row['state'] for row in figures['issue_named_mismatches']}
    require(all(state == 'extent-mismatch' for state in named.values()),
            f'issue-named mismatches are not all mismatches at {rev}: {named}')
    return figures


def self_test():
    """Each control must be rejected or change the measured result."""
    elf = (ROOT / TARGET).read_bytes()
    target = target_facts(elf)
    progress = loads((ROOT / PROGRESS).read_bytes())
    coverage = loads((ROOT / COVERAGE).read_bytes())
    base = measure(progress, coverage, target)
    rejected = []

    def expect_reject(name, fn):
        try:
            fn()
        except ValueError:
            rejected.append(name)
            return
        raise AssertionError(f'control not rejected: {name}')

    flipped = bytearray(elf)
    flipped[0x1418300] ^= 1  # first .text byte (file offset)
    expect_reject('flipped .text byte changes the target digest', lambda: target_facts(bytes(flipped)))
    expect_reject('catalogue bound to a foreign digest', lambda: measure(
        progress, {**coverage, 'targets': {'node115': {**coverage['targets']['node115'], 'sha256': '0' * 64}}},
        target))
    expect_reject('catalogue .text size differs from the ELF', lambda: measure(
        progress, coverage, {**target, 'text_bytes': target['text_bytes'] + 1}))
    expect_reject('duplicate JSON key', lambda: loads(b'{"a": 1, "a": 2}'))

    def gate_flip():
        comps = json.loads(json.dumps(progress['components'], sort_keys=True))
        next(iter(comps.values()))['gates']['identity'] ^= True
        changed = measure({**progress, 'components': comps}, coverage, target)
        require(changed['gates_true'] == base['gates_true'], 'flipped gate changes the count')
    expect_reject('a flipped gate is counted', gate_flip)

    def issue_figure_perturbed():
        require(divergences({**ISSUE_FIGURES, 'text_compared_bytes': ISSUE_FIGURES['text_compared_bytes'] + 1}) == {},
                'perturbed issue figure detected')
    expect_reject('a perturbed issue figure is detected', issue_figure_perturbed)
    return rejected


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--write', action='store_true')
    mode.add_argument('--baseline', metavar='REV')
    mode.add_argument('--self-test', action='store_true')
    args = ap.parse_args()
    out = HERE / 'measurements.json'
    if args.baseline:
        figures = baseline(args.baseline)
        print(f'method reproduces the {len(ISSUE_FIGURES)} quoted figure groups at {args.baseline}: '
              f"{figures['gates_true']}/{figures['gates_total']} gates, {figures['text_compared_bytes']:,} .text "
              f"compared, {figures['extent_mismatch_windows']} size mismatches, "
              f"{figures['first_party_windows']:,} first-party windows")
        return 0
    if args.self_test:
        rejected = self_test()
        print(f'negative controls rejected ({len(rejected)}/6): ' + '; '.join(rejected))
        return 0
    doc = live()
    if args.write:
        out.write_text(json.dumps(doc, indent=1, sort_keys=True) + '\n')
        print(f'wrote {out.relative_to(ROOT)}')
    committed = loads(out.read_bytes())
    if committed['inputs'] == doc['inputs']:
        # registry_drift reads the live shards, which move without a catalogue rebuild.
        stable = lambda d: {k: v for k, v in d.items() if k != 'registry_drift'}
        require(stable(committed) == stable(doc), 'measurements.json does not match its recorded inputs')
        print('measurements.json reproduced exactly from its recorded inputs')
    else:
        moved = {k: {'recorded': committed['figures'].get(k), 'now': v} for k, v in doc['figures'].items()
                 if committed['figures'].get(k) != v and not isinstance(v, (dict, list))}
        print('inputs moved since measurements.json; changed scalar figures:')
        print(json.dumps(moved, indent=1, sort_keys=True))
    f = doc['figures']
    print(f"#115 {TARGET_SHA256}: gates {f['gates_true']}/{f['gates_total']} {f['gates']}; .text "
          f"{f['text_compared_bytes']:,}/{f['text_bytes']:,} compared, {f['text_raw_equal_bytes']:,} raw-equal; "
          f"{f['extent_mismatch_windows']} size mismatches; first-party {f['first_party_windows']:,} windows, "
          f"{f['first_party_compared_bytes']:,} B compared, {f['first_party_raw_equal_bytes']:,} B raw-equal; "
          f"non-.text {f['data_compared_bytes']:,}/{f['non_text_file_bytes']:,} B in {f['data_windows']:,} windows")
    print('diverges from the issue body on:', ', '.join(sorted(doc['divergences_from_issue'])) or 'nothing')
    print('registry drift:', doc['registry_drift'])
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f'measure: {exc}', file=sys.stderr)
        raise SystemExit(1)
