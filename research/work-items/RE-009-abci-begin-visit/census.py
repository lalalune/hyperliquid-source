"""Register one begin-block bridge. Exclude the other callback specialization."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-begin-visit-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    windows = []
    if [r['start'] for r in records] != [0x5b34c40]:
        raise ValueError('unexpected bridges')
    for i, row in enumerate(records):
        start, end = row['start'], row['end']
        if end-start != 327 or not row['comparison']['relocation_qualified']:
            raise ValueError('bridge comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='abci', dependency='vendored-crates',
            target='node115', label=f'Begin-block mutable slice bridge ({start:#x})',
            start=start, end=end, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 Rayon 1.10.0 producer/consumer bridge over 288-byte entries',
            boundary_basis='Full ELF FDE and STT_FUNC, begin-block path through in_worker and StackJob with callback and recursion checked',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=end-start,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={report: census_sha, code: bodies_sha})
