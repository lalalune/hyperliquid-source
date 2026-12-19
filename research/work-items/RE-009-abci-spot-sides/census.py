"""One distinct 428-byte spot-book drop target."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-spot-sides-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    row, = records
    report, code = D+'/census.json', D+'/bodies.bin'
    if ((row['start'],row['end']) != (0x594b050,0x594b1fc)
            or not row['comparison']['relocation_qualified']):
        raise ValueError('side array extent or comparison')
    window = dict(
        id=WINDOW_PREFIX+'594b050', component='orderbook', dependency='rust-core',
        target='node115', label='Spot book side array drop via ABCI slot 2 (0x594b050)',
        start=row['start'], end=row['end'], target_body_sha256=row['target_body_sha256'],
        source_kind='Rust 1.95.0 ThinLTO drop_in_place of two L1Map sides',
        boundary_basis='Full ELF FDE and STT_FUNC, 64-byte receiver, book visitor and unwind records',
        source=dict(path=code, encoding='binary', offset=0, length=428,
                    body_sha256=row['source_body_sha256']),
        evidence=report, relocations=dict(path=report, pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={report:census_sha, code:bodies_sha})
