"""Two selected IntoIter folds, no helper or low-address peer credit."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-begin-spot-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D+'/census.json', D+'/bodies.bin'
    windows = []
    for i, (row, (a, size, name)) in enumerate(zip(records, [
        (0x5864060, 402, 'wide spot route'),
        (0x58672e0, 402, 'short spot route'),
    ], strict=True)):
        if (row['start'], row['end']) != (a, a+size) or not row['comparison']['relocation_qualified']:
            raise ValueError('spot fold extent or comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(a,'x'), component='exchange', dependency='rust-alloc',
            target='node115', label=f'Begin-block producer for {name} ({a:#x})',
            start=a, end=a+size, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 IntoIter fold mapping 112-byte requests to 160-byte outcomes',
            boundary_basis='Full ELF FDE and STT_FUNC, ABCI to exchange caller paths and unwind records',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records',i,'relocations'])))
    return dict(windows=windows, evidence_sha256={report:census_sha, code:bodies_sha})
