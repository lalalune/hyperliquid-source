"""Register six storage helpers by call chain, excluding the other deque drop."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-filtered-storage-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    windows = []
    for i, (start, size, count, label) in enumerate([
        (0x4d00af0, 2998, 31, 'BTreeMap bulk_push over owned 136-byte rows'),
        (0x4d5f120, 794, 3, 'BTreeMap DedupSortedIter::next over owned rows'),
        (0x4c2f3f0, 175, 5, 'DedupSortedIter cleanup for filtered map'),
        (0x59ce240, 256, 2, 'IntoIter::drop for remaining filtered rows'),
        (0x4c2b900, 140, 2, 'Nested Option cleanup for buffered filtered row'),
        (0x585ba80, 415, 2, 'VecDeque::drop for filtered rows'),
    ]):
        row = records[i]
        if ((row['start'], row['end']) != (start, start+size)
                or len(row['relocations']) != count or sorted(row['hits']) != ([0x24fdd00, start] if start == 0x585ba80 else [start])
                or not row['comparison']['relocation_qualified']):
            raise ValueError('unexpected row')
        window = dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='abci', target='node115',
            label=f'{label} ({start:#x})', start=start, end=start+size,
            target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 filtered map BTreeMap and VecDeque paths',
            boundary_basis='Complete ELF FDE and STT_FUNC, relocation chain from 0x4da8f20 via 0x5161b10 or 0x4ded5a0.',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations']))
        window['dependency'] = 'rust-core' if start == 0x4c2b900 else 'rust-core' if ('drop_in_place' in row['symbol'] and (row['symbol'].startswith('_ZN4core3ptr') or '_4core3ptr13drop_in_place' in row['symbol'][:64])) else 'rust-alloc'
        windows.append(window)
    return dict(windows=windows, evidence_sha256={report: census_sha, code: bodies_sha})
