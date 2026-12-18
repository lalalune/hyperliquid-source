"""Register the two independent Rayon specializations only."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-batch-driver-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    windows = []
    if [r['start'] for r in records] != [0x5b5b8f0, 0x5b5bac0]:
        raise ValueError('unexpected drivers')
    for i, row in enumerate(records):
        start, end = row['start'], row['end']
        if end-start != 455 or not row['comparison']['relocation_qualified']:
            raise ValueError('driver comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='abci', dependency='vendored-crates',
            target='node115', label=f'Rayon batch driver to {row["bridge"]} ({start:#x})',
            start=start, end=end, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 Rayon 1.10.0 owned batch producer and mapped consumer',
            boundary_basis='Full ELF FDE and STT_FUNC, collector call and independent bridge to group callback route',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=end-start,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={report: census_sha, code: bodies_sha})
