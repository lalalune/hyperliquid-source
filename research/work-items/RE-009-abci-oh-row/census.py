"""One complete OH visitor. Constructors and drops are controls only."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-oh-row-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D+'/census.json', D+'/bodies.bin'
    row, = records
    a = 0x4e1a9b0
    if (row['start'], row['end']) != (a, a+348) or not row['comparison']['relocation_qualified']:
        raise ValueError('OH extent or comparison')
    window = dict(
        id=WINDOW_PREFIX+format(a,'x'), component='abci', target='node115',
        label='ABCI OH row visitor for Time and nested vector (0x4e1a9b0)',
        start=a, end=a+348, target_body_sha256=row['target_body_sha256'],
        source_kind='Rust 1.95.0 ThinLTO two-child row with singleton payload wrapper',
        boundary_basis='Full ELF FDE and STT_FUNC, descriptor 0x64b0310 and unwind records',
        source=dict(path=code, encoding='binary', offset=0, length=348,
                    body_sha256=row['source_body_sha256']),
        evidence=report, relocations=dict(path=report, pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={report:census_sha, code:bodies_sha})
