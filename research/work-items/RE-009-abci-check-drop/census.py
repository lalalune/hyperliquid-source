"""Two new FDEs reached from the nested checks. Keep the registered I/O helper out."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-check-drop-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    windows = []
    for i, (row, (start, length, role)) in enumerate(zip(
            records, [(0x5951270, 815, 'inlined inner dispatch'),
                      (0x5957380, 224, 'nested payload')], strict=True)):
        if (row['start'], row['end']) != (start, start+length) or not row['comparison']['relocation_qualified']:
            raise ValueError('check drop extent or bytes')
        window = dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='abci', target='node115',
            label=f'ABCI action check result cleanup, {role} ({start:#x})',
            start=start, end=start+length, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 shared node error layout and owned variant payloads',
            boundary_basis='Full ELF FDE, STT_FUNC, ABCI callers, verified dispatch and unwind',
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=length,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations']))
        if i == 1:
            window['dependency'] = 'rust-core'
        windows.append(window)
    return dict(windows=windows, evidence_sha256={report: census_sha, code: bodies_sha})
