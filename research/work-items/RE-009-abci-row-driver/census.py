"""Register the three caller-bound Rayon specializations only."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-row-driver-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    windows = []
    if [r['start'] for r in records] != [0x5b3da10, 0x5b3dc90, 0x5b3d790]:
        raise ValueError('unexpected collectors')
    for i, row in enumerate(records):
        start, end = row['start'], row['end']
        if end-start != 324 or not row['comparison']['relocation_qualified']:
            raise ValueError('collector comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='abci', dependency='vendored-crates',
            target='node115', label=f'Rayon address driver from {row["caller"]} ({start:#x})',
            start=start, end=end, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 Rayon 1.10.0 producer callback over 20-byte keys',
            boundary_basis='Full ELF FDE and STT_FUNC, exact-length collector and distinct recursive bridge',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=end-start,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={report: census_sha, code: bodies_sha})
