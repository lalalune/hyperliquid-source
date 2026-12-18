"""Register the queued compact job, excluding the flat peer."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-begin-queued-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    row, = records
    start, end = row['start'], row['end']
    if (start, end) != (0x565e5f0, 0x565e8fa) or not row['comparison']['relocation_qualified']:
        raise ValueError('job extent or comparison')
    window = dict(
        id=WINDOW_PREFIX+format(start, 'x'), component='abci', dependency='vendored-crates',
        target='node115', label='Rayon queued job over borrowed deque slices (0x565e5f0)',
        start=start, end=end, target_body_sha256=row['target_body_sha256'],
        source_kind='Rust 1.95.0 rayon-core 1.12.1 StackJob::execute from begin-compact',
        boundary_basis='Full ELF FDE and STT_FUNC, two execute references in 0x59dd7b0 and 28-byte TLS cleanup checked in verify.py.',
        source=dict(path=code, encoding='binary', offset=row['source_offset'], length=end-start,
                    body_sha256=row['source_body_sha256']),
        evidence=report, relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={report: census_sha, code: bodies_sha})
