"""RE-009 #3923. Register only caller-bound dependency windows."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-row-lists-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name
LABELS = {
    0x5b32e20: 'collect_vec_list from 0x50fde50',
    0x5b32f80: 'collect_vec_list from 0x50fd0e0',
    0x5b330e0: 'collect_vec_list from 0x50fc360',
    0x562b200: 'linked list node cleanup',
    0x567a320: 'LinkedList drop',
    0x5b0da90: 'row slice cleanup',
    0x5b0fdd0: 'row vector cleanup',
    0x5b131a0: 'list folder cleanup',
    0x5b6d160: 'CollectResult drop',
}


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    windows = []
    if [r['start'] for r in records] != list(LABELS):
        raise ValueError('unexpected addresses')
    for i, row in enumerate(records):
        start, end = row['start'], row['end']
        if row['unwind'] != 'equal' or not row['comparison']['relocation_qualified']:
            raise ValueError('comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='abci', dependency=row['dependency'],
            target='node115', label=f'Rayon address rows {LABELS[start]} ({start:#x})',
            start=start, end=end, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 Rayon 1.10.0 owned row list probe',
            boundary_basis='Complete ELF FDE and STT_FUNC, native collection and cleanup calls',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=end-start,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={report: census_sha, code: bodies_sha})
