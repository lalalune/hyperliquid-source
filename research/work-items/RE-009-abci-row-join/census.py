"""Register the filtered-row join closure, excluding the existing peer."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-row-join-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    row, = records
    start, end = row['start'], row['end']
    if (start, end) != (0x54494d0, 0x544998b) or not row['comparison']['relocation_qualified']:
        raise ValueError('join extent or comparison')
    window = dict(
        id=WINDOW_PREFIX+format(start, 'x'), component='abci', dependency='vendored-crates',
        target='node115', label='Rayon join closure on filtered 152-byte entries (0x54494d0)',
        start=start, end=end, target_body_sha256=row['target_body_sha256'],
        source_kind='Rust 1.95.0 rayon-core 1.12.1 join_context closure over borrowed entries',
        boundary_basis='Full ELF FDE and STT_FUNC, two StackJob calls, bridge and inline job edges. Two deque locations differ.',
        source=dict(path=code, encoding='binary', offset=row['source_offset'], length=end-start,
                    body_sha256=row['source_body_sha256']),
        evidence=report, relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={report: census_sha, code: bodies_sha})
