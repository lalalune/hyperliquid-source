"""Only the two upper ABCI visitor FDEs."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-side-visitor-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D+'/census.json', D+'/bodies.bin'
    windows = []
    for i, (row, (a, size, name)) in enumerate(zip(records, [
        (0x5106a30, 5, "forwarder"),
        (0x5869e80, 475, "two wrapped maps and length"),
    ], strict=True)):
        if (row['start'], row['end']) != (a, a+size) or not row['comparison']['relocation_qualified']:
            raise ValueError('visitor extent or comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(a,'x'), component='abci',
            target='node115', label=f'ABCI spot side visitor {name} ({a:#x})',
            start=a, end=a+size, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO array visitor, 64-byte receiver',
            boundary_basis='Full ELF FDE and STT_FUNC, ABCI slot 2 descriptor and unwind records',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records',i,'relocations'])))
    return dict(windows=windows, evidence_sha256={report:census_sha, code:bodies_sha})
