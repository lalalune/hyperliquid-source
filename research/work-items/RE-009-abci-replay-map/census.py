"""Register only the replay map constructor, not its library controls."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-replay-map-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    row = records[0]
    if (row['start'], row['end'], row['source_offset']) != (0x4dc0330, 0x4dc0459, 0):
        raise ValueError('unexpected constructor')
    if not row['comparison']['relocation_qualified'] or len(row['relocations']) != 7:
        raise ValueError('constructor comparison')
    window = dict(
        id=WINDOW_PREFIX+'4dc0330', component='abci', target='node115',
        label='Replay address map from remapped 96-byte rows (0x4dc0330)',
        start=row['start'], end=row['end'], target_body_sha256=row['target_body_sha256'],
        source_kind='Rust 1.95.0 stable sort, swap-dedup and small/tree map construction',
        boundary_basis='Full ELF FDE and STT_FUNC, calls from four replay timer callbacks',
        source=dict(path=code, encoding='binary', offset=0, length=297,
                    body_sha256=row['source_body_sha256']),
        evidence=report, relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={report: census_sha, code: bodies_sha})
