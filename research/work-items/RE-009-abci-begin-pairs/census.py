"""Register the tree reference builder and one owned-vector bridge."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-begin-pairs-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    windows = []
    if [r['start'] for r in records] != [0x5b790b0, 0x5b3d8e0]:
        raise ValueError('unexpected pruning targets')
    for i, row in enumerate(records):
        start, end = row['start'], row['end']
        if end-start != [784, 297][i] or not row['comparison']['relocation_qualified']:
            raise ValueError('pruning comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='abci', dependency=['rust-alloc', 'vendored-crates'][i],
            target='node115', label=['Begin-block user tree reference collector', 'Begin-block reference vector bridge'][i],
            start=start, end=end, target_body_sha256=row['target_body_sha256'],
            source_kind=['Rust 1.95.0 Vec::from_iter on borrowed BTreeMap entries',
                         'Rust 1.95.0 Rayon 1.10.0 bridge on owned vector of pairs of references'][i],
            boundary_basis='Full ELF FDE and STT_FUNC, prune_book_empty_user_states path through grouped driver and callback',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=end-start,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={report: census_sha, code: bodies_sha})
