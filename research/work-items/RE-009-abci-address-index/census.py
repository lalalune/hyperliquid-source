"""One distinct 653-byte address index."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-address-index-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    row, = records
    report, code = D+'/census.json', D+'/bodies.bin'
    if ((row['start'],row['end']) != (0x46a3480,0x46a370d)
            or not row['comparison']['relocation_qualified']):
        raise ValueError('address index extent or comparison')
    window = dict(
        id=WINDOW_PREFIX+'46a3480', component="abci",
        target='node115', label='ABCI slot 6 shared Address index visitor (0x46a3480)',
        start=row['start'], end=row['end'], target_body_sha256=row['target_body_sha256'],
        source_kind='Rust 1.95.0 ThinLTO dense index visitor with identical address leaf types',
        boundary_basis='Full ELF FDE and STT_FUNC, 72-byte receiver, tracker visitor and unwind records',
        source=dict(path=code, encoding='binary', offset=0, length=653,
                    body_sha256=row['source_body_sha256']),
        evidence=report, relocations=dict(path=report, pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={report:census_sha, code:bodies_sha})
