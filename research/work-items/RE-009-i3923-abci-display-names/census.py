"""Register the display-name sequence; the element already has a window from another packet."""
from pathlib import Path

D = 'research/work-items/' + Path(__file__).resolve().parent.name
WINDOW_PREFIX = 'node115-fp-abci-display-names-'


def build_delta(records, bodies_sha, census_sha):
    code, evidence = D+'/bodies.bin', D+'/census.json'
    expected = [(0x4186d30, 660, 9, 'sequence'), (0x41ac410, 653, 14, 'element')]
    windows = []
    offset = 0
    for i, (row, (start, size, slots, label)) in enumerate(zip(records, expected, strict=True)):
        if ((row['start'], row['end'], row['source_offset']) != (start, start+size, offset)
                or not row['comparison']['relocation_qualified']
                or len(row['relocations']) != slots):
            raise ValueError('display-name extent or relocations')
        if start == 0x41ac410:          # node115-i3929-p20-rmp-pairs-41ac410 covers it
            offset += size
            continue
        windows.append(dict(
            id=WINDOW_PREFIX+format(start,'x'), component='abci', target='node115',
            label=f'user_to_display_name {label} ({start:#x})',
            start=start, end=start+size, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 hybrid map with 20-byte hex identifier and String',
            boundary_basis='Whole .text FDE vs STT_FUNC, caller, CFI and exception table checked',
            source=dict(path=code,encoding='binary',offset=offset,length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=evidence,relocations=dict(path=evidence,pointer=['records',i,'relocations'])))
        offset += size
    return dict(windows=windows,evidence_sha256={code:bodies_sha,evidence:census_sha})
