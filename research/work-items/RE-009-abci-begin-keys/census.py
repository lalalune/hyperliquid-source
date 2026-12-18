"""Register only the shared alloc projection for the two begin-block callers."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-begin-keys-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    row, = records
    if (row['start'], row['end']) != (0x5b86500, 0x5b8660b) or not row['comparison']['relocation_qualified']:
        raise ValueError('key projection extent or bytes')
    window = dict(
        id=WINDOW_PREFIX+'5b86500', component="exchange", dependency="rust-alloc", target='node115',
        label='Begin-block projection from 24-byte rows (0x5b86500)',
        start=row['start'], end=row['end'], target_body_sha256=row['target_body_sha256'],
        source_kind='Rust 1.95.0 alloc Vec::from_iter over mapped slice iterator',
        boundary_basis='Full ELF FDE, STT_FUNC, ABCI to exchange calls, GOT and unwind comparison',
        source=dict(path=code, encoding='binary', offset=0, length=267,
                    body_sha256=row['source_body_sha256']),
        evidence=report, relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={report: census_sha, code: bodies_sha})
