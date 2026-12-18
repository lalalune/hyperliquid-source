"""Register the filtered map and Vec::dedup_by, excluding shared controls."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-filtered-map-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    windows = []
    for i, (start, size, count, label) in enumerate([
        (0x4da8f20, 323, 11, 'Filtered 136-byte row map constructor'),
        (0x5b2d9c0, 939, 5, 'Vec::dedup_by with 136-byte row swap and nested cleanup'),
    ]):
        row = records[i]
        if ((row['start'], row['end']) != (start, start+size)
                or len(row['relocations']) != count or row['hits'] != [start]
                or not row['comparison']['relocation_qualified']):
            raise ValueError('unexpected row')
        window = dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='abci', target='node115',
            label=f'{label} ({start:#x})', start=start, end=start+size,
            target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 stable sort, swap-dedup and small/tree map probe',
            boundary_basis='Complete ELF FDE and STT_FUNC, five constructor calls and dedup call 0x4da8f6b. Projection differs.',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations']))
        if i:
            window['dependency'] = 'rust-alloc'
        windows.append(window)
    return dict(windows=windows, evidence_sha256={report: census_sha, code: bodies_sha})
