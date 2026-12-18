"""One rust-core specialization. Executed already has a comparison."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-postblock-outcome-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    row, = records
    start, end = row['start'], row['end']
    if (start, end) != (0x563a9c0, 0x563ab51) or not row['comparison']['relocation_qualified']:
        raise ValueError('check')
    report, code = D + '/census.json', D + '/bodies.bin'
    window = dict(id=WINDOW_PREFIX+'563a9c0', component="abci", dependency="rust-core", target='node115',
                  label='Post-block outcome cleanup (0x563a9c0)',
                  start=start, end=end, target_body_sha256=row['target_body_sha256'],
                  source_kind='Rust 1.95.0 drop glue over post-block reply and user',
                  boundary_basis='Complete ELF FDE and STT_FUNC. Direct calls and tail jump from executed row cleanup',
                  source=dict(path=code, encoding='binary', offset=row['source_offset'], length=end-start,
                              body_sha256=row['source_body_sha256']),
                  evidence=report, relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={report: census_sha, code: bodies_sha})
