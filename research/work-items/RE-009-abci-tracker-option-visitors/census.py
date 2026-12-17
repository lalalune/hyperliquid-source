"""One tracker-root window per distinct compiled body."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-tracker-option-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    path = D + '/census.json'
    source = D + '/bodies.bin'
    windows = []
    for i, start, label in [(0, 0x532e3b0, 'Signature tracker optional digest root visitor'),
                            (2, 0x532e630, 'VTG optional value root visitor'),
                            (5, 0x4d3f7f0, 'VTG zero-width key root visitor')]:
        r = records[i]
        if r['start'] != start or not r['comparison']['relocation_qualified']:
            raise ValueError(hex(start))
        w = dict(id=WINDOW_PREFIX+format(start, 'x'), label=label, component='abci',
                 target='node115', start=start, end=r['end'], target_body_sha256=r['target_body_sha256'],
                 source_kind='Independent Rust 1.95.0 tracker root visitor',
                 boundary_basis='Complete #115 FDE, object STT_FUNC, record call or descriptor',
                 source=dict(path=source, encoding='binary', offset=r['source_offset'],
                             length=r['end']-start, body_sha256=r['source_body_sha256']),
                 evidence=path)
        if r['relocations']:
            w['relocations'] = dict(path=path, pointer=['records', i, 'relocations'])
        windows.append(w)
    return dict(windows=windows, evidence_sha256={path: census_sha, source: bodies_sha})
