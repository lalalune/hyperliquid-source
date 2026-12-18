"""Register only cleanup with direct row-driver and bridge attribution."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-row-drain-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name
META = {
    0x5b20d20: (220, 'Rayon address vector drain cleanup', 'Rayon 1.10.0 Drain over 20-byte keys',
                'six driver calls and two memmove imports'),
    0x5b0b540: (128, 'Rayon uncommitted row cleanup', 'drop_in_place of 136-byte row',
                'three bridge unwind paths and two sdallocx references'),
}


def build_delta(records, bodies_sha, census_sha):
    report, code = D + '/census.json', D + '/bodies.bin'
    windows = []
    if [r['start'] for r in records] != list(META):
        raise ValueError('unexpected cleanup set')
    for i, row in enumerate(records):
        start, end = row['start'], row['end']
        size, label, kind, basis = META[start]
        if end-start != size or not row['comparison']['relocation_qualified']:
            raise ValueError('cleanup comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='abci', dependency='rust-core',
            target='node115', label=f'{label} ({start:#x})',
            start=start, end=end, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 ' + kind,
            boundary_basis='Full ELF FDE and STT_FUNC, ' + basis,
            source=dict(path=code, encoding='binary', offset=row['source_offset'], length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=report, relocations=dict(path=report, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={report: census_sha, code: bodies_sha})
