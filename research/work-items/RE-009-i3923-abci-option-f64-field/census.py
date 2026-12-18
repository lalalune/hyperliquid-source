"""Register only the placed dynamic-key Option<f64> field."""
from pathlib import Path

WINDOW_PREFIX = 'node115-fp-abci-option-f64-field-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D+'/census.json', D+'/bodies.bin'
    row, = records
    if ((row['start'], row['end']) != (0x3d34dd0, 0x3d34f0c) or
            not row['comparison']['relocation_qualified'] or
            not bodies_sha == row['source_body_sha256'] == row['target_body_sha256']):
        raise ValueError('unverified field')
    window = dict(
        id=WINDOW_PREFIX+'3d34dd0', component='abci', target='node115',
        label='ABCI optional f64 field for partial_liquidation_cooldown and pt.prp.A (0x3d34dd0)',
        start=row['start'], end=row['end'], target_body_sha256=bodies_sha,
        source_kind='Rust 1.95.0 derived field, rmp-serde 1.3.0, four independently placed calls/branches',
        boundary_basis='Full .text FDE and STT_FUNC, unique fixed-byte match, identical placed CFI',
        source=dict(path=code,encoding='binary',offset=0,length=316,body_sha256=bodies_sha),
        evidence=report)
    return dict(windows=[window], evidence_sha256={report:census_sha,code:bodies_sha})
