"""Register the split deque driver and three associated Rayon jobs."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-begin-compact-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    windows = []
    if [r['start'] for r in records] != [0x5aabf80, 0x59dd7b0, 0x5447e40, 0x5a3f5d0]:
        raise ValueError('unexpected pruning targets')
    for i, row in enumerate(records):
        start, end = row['start'], row['end']
        if end-start != [406, 1193, 420, 302][i] or not row['comparison']['relocation_qualified']:
            raise ValueError('pruning comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='abci', dependency='vendored-crates',
            target='node115', label='Begin-block deque pruning ' + ['chain driver', 'join', 'inline job', 'job cleanup'][i],
            start=start, end=end, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 Rayon 1.10.0 and rayon-core 1.12.1 borrowed VecDeque filter_map',
            boundary_basis='Full ELF FDE and STT_FUNC on grouped pruning path. Join has two differing deque Locations.',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=end-start,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={report: census_sha, code: bodies_sha})
