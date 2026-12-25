"""Only the two descriptor targets. No extra credit for callees."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-vtg-drop-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D+'/census.json', D+'/bodies.bin'
    windows = []
    for i, (row, (va, size, name)) in enumerate(zip(records, [
        (0x4df9000, 850, 'VoteGlobalAction key'),
        (0x46e91d0, 20, 'variant 94 optional validator vote'),
    ], strict=True)):
        if (row['start'], row['end']) != (va, va+size) or not row['comparison']['relocation_qualified']:
            raise ValueError('extent or comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(va, 'x'), component='abci', dependency='rust-core',
            target='node115', label=f'Slot 32 {name} destructor ({va:#x})',
            start=va, end=va+size, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO vote ordering model and consuming iterator steps',
            boundary_basis='Complete ELF FDE and STT_FUNC, slot 32 descriptor, branch targets and unwind',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={report:census_sha, code:bodies_sha})
