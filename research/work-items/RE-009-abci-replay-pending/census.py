"""Register the first replay path only. Keep the second path in the comparison."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-replay-pending-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    if [r['start'] for r in records] != [0x4de0540, 0x4de1d80, 0x5afa030, 0x5afa1f0]:
        raise ValueError('unexpected pending map or ready queue')
    path = D + '/census.json'
    source = D + '/bodies.bin'
    windows = []
    for i, label in [(0, 'Replay timer map retain and tree demotion'),
                     (2, 'Replay ready queue scan, take and retain')]:
        r = records[i]
        windows.append(dict(id=WINDOW_PREFIX + format(r['start'], 'x'), label=label, component='abci',
            target='node115', start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
            source_kind='Independent Rust 1.95.0 ABCI layout probe',
            boundary_basis='Complete #115 FDE, object STT_FUNC and seven checked relocation fields',
            source=dict(path=source, encoding='binary', offset=r['source_offset'],
                        length=r['end']-r['start'], body_sha256=r['source_body_sha256']),
            evidence=path, relocations=dict(path=path, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={path: census_sha, source: bodies_sha})
