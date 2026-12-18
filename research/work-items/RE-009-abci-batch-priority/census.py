"""Register the first-party partition and three dependency specializations."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-batch-priority-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name
SPECS = [
    (0x548c8e0, 1358, 'Checked action priority partition', None),
    (0x5b6ee00, 2529, 'Four chained checked row iterators into Vec', 'rust-alloc'),
    (0x5b28650, 192, 'Four chained checked row iterators drop', 'rust-core'),
    (0x58679a0, 881, 'Batch fold with gate at exchange +0xd88', None),
    (0x5868030, 881, 'Batch fold with gate at exchange +0x18f8', None),
    (0x59557a0, 359, "Indexed batch result collector outcome drop", "rust-core"),
]


def build_delta(records, bodies_sha, census_sha):
    path = D + '/census.json'
    source = D + '/bodies.bin'
    windows = []
    for i, (row, spec) in enumerate(zip(records, SPECS, strict=True)):
        start, size, label, dep = spec
        if (row['start'], row['end']) != (start, start+size) or not row['comparison']['relocation_qualified']:
            raise ValueError(label)
        w = dict(id=WINDOW_PREFIX+format(start, 'x'), label=f'{label} ({hex(start)})',
                 component='abci', target='node115', start=start, end=start+size,
                 target_body_sha256=row['target_body_sha256'],
                 source_kind='Independent Rust 1.95.0 batch partition in the fold probe',
                 boundary_basis='Complete #115 FDE, STT_FUNC and direct calls on the apply_block batch path',
                 source=dict(path=source, encoding='binary', offset=row['source_offset'], length=size,
                             body_sha256=row['source_body_sha256']),
                 evidence=path, relocations=dict(path=path, pointer=['records', i, 'relocations']))
        if dep:
            w.update(dependency=dep, source_kind='Rust 1.95.0 sysroot generic over checked action rows')
        windows.append(w)
    return dict(windows=windows, evidence_sha256={path: census_sha, source: bodies_sha})
