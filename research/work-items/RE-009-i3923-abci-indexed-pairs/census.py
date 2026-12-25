"""Register the funding value element; the three sequence FDEs already have windows from another packet."""
from pathlib import Path

D = 'research/work-items/' + Path(__file__).resolve().parent.name
WINDOW_PREFIX = 'node115-fp-abci-indexed-pairs-'


def build_delta(records, bodies_sha, census_sha):
    code, evidence = D+'/bodies.bin', D+'/census.json'
    expected = [(0x412cf10,486,8,'perp_to_funding sequence'),
                (0x413a310,486,8,'override_impact_usd sequence'),
                (0x417ab80,486,8,'dtl sequence'),
                (0x41d0f90,279,4,'perp_to_funding f64 tuple element')]
    windows = []
    offset = 0
    for i, (row, (start, size, slots, label)) in enumerate(zip(records, expected, strict=True)):
        if ((row['start'], row['end'], row['source_offset']) != (start, start+size, offset)
                or not row['comparison']['relocation_qualified']
                or len(row['relocations']) != slots):
            raise ValueError('indexed writer extent or relocations')
        if start != 0x41d0f90:          # node115-i3929-rmp-pair-element-* covers it
            offset += size
            continue
        windows.append(dict(
            id=WINDOW_PREFIX+format(start,'x'), component='abci', target='node115',
            label=f'rmp-serde {label} ({start:#x})',
            start=start, end=start+size, target_body_sha256=row['target_body_sha256'],
            source_kind='Rust 1.95.0 rmp-serde 1.3.0 with borrowed IndexMap 2.7.1',
            boundary_basis='Whole .text FDE vs STT_FUNC, caller, CFI and LSDA presence checked',
            source=dict(path=code,encoding='binary',offset=offset,length=size,
                        body_sha256=row['source_body_sha256']),
            evidence=evidence,relocations=dict(path=evidence,pointer=['records',i,'relocations'])))
        windows[-1]["dependency"] = "vendored-crates"
        offset += size
    return dict(windows=windows,evidence_sha256={code:bodies_sha,evidence:census_sha})
