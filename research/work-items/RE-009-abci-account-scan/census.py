"""Only the state account scan. Its tree helper already has a dependency entry."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-account-scan-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    row, = records
    if (row['start'], row['end']) != (0x55ffa50, 0x55ffc85) or not row['comparison']['relocation_qualified']:
        raise ValueError('account scan extent or bytes')
    window = dict(
        id=WINDOW_PREFIX+'55ffa50', component='abci', target='node115',
        label='ABCI state account check over quote rows (0x55ffa50)',
        start=row['start'], end=row['end'], target_body_sha256=row['target_body_sha256'],
        source_kind='Rust 1.95.0 dual-form account scan using VecDeque and BTreeMap',
        boundary_basis='Full ELF FDE, STT_FUNC, ABCI calls, iterator call and unwind comparison',
        source=dict(path=code, encoding='binary', offset=0, length=565,
                    body_sha256=row['source_body_sha256']),
        evidence=report, relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={report: census_sha, code: bodies_sha})
