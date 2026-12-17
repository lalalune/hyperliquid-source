"""Only the ABCI version check. Keep the two supporting helpers out of the registry."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-startup-version-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    row, = records
    start, end = row['start'], row['end']
    if (start, end) != (0x595aff0, 0x595b1a0) or not row['comparison']['relocation_qualified']:
        raise ValueError('check')
    report, code = D + '/census.json', D + '/bodies.bin'
    window = dict(id=WINDOW_PREFIX+'595aff0', component='abci', target='node115',
                  label='Startup state and expected hardfork version check (0x595aff0)',
                  start=start, end=end, target_body_sha256=row['target_body_sha256'],
                  source_kind='Independent Rust 1.95.0 probe with external path, reader and resolver boundaries',
                  boundary_basis='Complete ELF FDE and STT_FUNC. Startup callers through 0x64e7468',
                  source=dict(path=code, encoding='binary', offset=row['source_offset'], length=end-start,
                              body_sha256=row['source_body_sha256']),
                  evidence=report, relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={report: census_sha, code: bodies_sha})
