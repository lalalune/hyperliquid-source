"""One complete Rayon dependency. No credit for the callback or helpers."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-zip-bridge-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D+'/census.json', D+'/bodies.bin'
    row, = records
    a = 0x5b37320
    if (row['start'], row['end']) != (a, a+715) or row['raw_equal_bytes']!=686 or len(row['relocations'])!=9:
        raise ValueError('bridge extent or comparison')
    window = dict(
        id=WINDOW_PREFIX+format(a,'x'), component='abci', dependency='vendored-crates', target='node115',
        label='Rayon 1.10.0 zip bridge for 59 ABCI root slots (0x5b37320)',
        start=a, end=a+715, target_body_sha256=row['target_body_sha256'],
        source_kind='Rust 1.95.0 ThinLTO vendored Rayon zip of mutable slice and owned array',
        boundary_basis='Full ELF FDE and STT_FUNC, callback 0x57c3b30 and both split panic locations',
        source=dict(path=code, encoding='binary', offset=0, length=715,
                    body_sha256=row['source_body_sha256']),
        evidence=report, relocations=dict(path=report, pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={report:census_sha, code:bodies_sha})
