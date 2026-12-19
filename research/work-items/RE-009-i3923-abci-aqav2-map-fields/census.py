"""Two nonoverlapping map field writers."""
from pathlib import Path

D = 'research/work-items/' + Path(__file__).resolve().parent.name
WINDOW_PREFIX = 'node115-fp-abci-aqav2-map-'


def build_delta(records,bodies_sha,census_sha):
    code, evidence = D+'/bodies.bin', D+'/census.json'
    windows = []
    for i,(row,(va,n,key)) in enumerate(zip(records,[(0x3d30c60,289,'h'),(0x3d35250,280,'wo')],strict=True)):
        if ((row['start'],row['end'])!=(va,va+n) or not row['comparison']['relocation_qualified']
                or len(row['relocations'])!=3):
            raise ValueError('map field extent or slots')
        windows.append(dict(id=WINDOW_PREFIX+format(va,'x'),component='abci',target='node115',
                     label=f'ABCI Aqav2 {key} map field ({va:#x})',
                     start=va,end=va+n,target_body_sha256=row['target_body_sha256'],
                     source_kind='Rust 1.95.0 MessagePack L1Map field with date key projection',
                     boundary_basis='Whole FDE vs STT_FUNC, named callers, literal and placed CFI',
                     source=dict(path=code,encoding='binary',offset=row['source_offset'],length=n,
                                 body_sha256=row['source_body_sha256']),
                     evidence=evidence,relocations=dict(path=evidence,pointer=['records',i,'relocations'])))
    return dict(windows=windows,evidence_sha256={code:bodies_sha,evidence:census_sha})
