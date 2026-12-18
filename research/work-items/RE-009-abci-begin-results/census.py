"""Two selected drop glue bodies, no helper or low-address peer credit."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-begin-results-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D+'/census.json', D+'/bodies.bin'
    windows = []
    for i, (row, (a, size, name)) in enumerate(zip(records, [
        (0x562f0e0, 405, 'paired 160-byte outcome vectors'),
        (0x5b0ec10, 584, 'payload with 648-byte rows and deque or tree index'),
    ], strict=True)):
        if (row['start'], row['end']) != (a, a+size) or not row['comparison']['relocation_qualified']:
            raise ValueError('result cleanup extent or comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(a,'x'), component='exchange', dependency='rust-core',
            target='node115', label=f'Begin-block cleanup for {name} ({a:#x})',
            start=a, end=a+size, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 Drop and drop_in_place on independent result layouts',
            boundary_basis='Full ELF FDE and STT_FUNC, ABCI to exchange caller paths and unwind records',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records',i,'relocations'])))
    return dict(windows=windows, evidence_sha256={report:census_sha, code:bodies_sha})
