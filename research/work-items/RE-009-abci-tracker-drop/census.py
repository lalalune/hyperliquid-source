"""Four tracker drops. No method or helper credit."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-tracker-drop-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D+'/census.json', D+'/bodies.bin'
    windows = []
    for i, (row, (a, size, name)) in enumerate(zip(records, [
        (0x484f530, 383, "state +0x2278"),
        (0x4854c20, 383, "state +0x2330"),
        (0x56216f0, 383, "slot 56"),
        (0x5624f10, 383, "slot 57"),
    ], strict=True)):
        if (row['start'], row['end']) != (a, a+size) or not row['comparison']['relocation_qualified']:
            raise ValueError('tracker extent or comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(a,'x'), component='abci', dependency='rust-core',
            target='node115', label=f'ABCI tracker drop_in_place for {name} ({a:#x})',
            start=a, end=a+size, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO tracker drop, 184-byte receiver',
            boundary_basis='Full ELF FDE and STT_FUNC, ABCI receiver offsets and unwind records',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records',i,'relocations'])))
    return dict(windows=windows, evidence_sha256={report:census_sha, code:bodies_sha})
