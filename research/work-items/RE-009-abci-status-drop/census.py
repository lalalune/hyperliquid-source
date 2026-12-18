"""One node-specific error envelope, excluding all three registered callees."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-status-drop-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    row, = records
    if (row['start'], row['end']) != (0x5b1b250, 0x5b1b438) or not row['comparison']['relocation_qualified']:
        raise ValueError('error drop extent or bytes')
    window = dict(
        id=WINDOW_PREFIX+'5b1b250', component='abci', target='node115',
        label='ABCI action status error destruction, outer tag dispatch (0x5b1b250)',
        start=row['start'], end=row['end'], target_body_sha256=row['target_body_sha256'],
        source_kind='Rust 1.95.0 shared node error layout and owned variant payloads',
        boundary_basis='Full ELF FDE, STT_FUNC, ABCI calls, three dispatch tables and unwind comparison',
        source=dict(path=code, encoding='binary', offset=0, length=488,
                    body_sha256=row['source_body_sha256']),
        evidence=report, relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={report: census_sha, code: bodies_sha})
