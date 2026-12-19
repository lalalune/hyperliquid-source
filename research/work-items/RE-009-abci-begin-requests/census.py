"""Two selected request collectors, no helper or low-address peer credit."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-begin-requests-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D+'/census.json', D+'/bodies.bin'
    windows = []
    for i, (row, (a, size, name)) in enumerate(zip(records, [
        (0x5b8ec40, 1172, 'short request route'),
        (0x5b95470, 1172, 'wide request route'),
    ], strict=True)):
        if (row['start'], row['end']) != (a, a+size) or not row['comparison']['relocation_qualified']:
            raise ValueError('request collector extent or comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(a,'x'), component='exchange', dependency='rust-alloc',
            target='node115', label=f'Begin-block collector for {name} ({a:#x})',
            start=a, end=a+size, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO Vec collector flattening 112-byte request batches',
            boundary_basis='Full ELF FDE and STT_FUNC, ABCI to exchange caller paths and unwind records',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records',i,'relocations'])))
    return dict(windows=windows, evidence_sha256={report:census_sha, code:bodies_sha})
