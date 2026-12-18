"""Two nonoverlapping required f64 field writers."""
from pathlib import Path

D = 'research/work-items/' + Path(__file__).resolve().parent.name
WINDOW_PREFIX = 'node115-fp-abci-required-f64-'


def build_delta(records,bodies_sha,census_sha):
    code, evidence = D+'/bodies.bin', D+'/census.json'
    windows = []
    for i,(row,(va,n,key)) in enumerate(zip(records,[(0x3d32d20,90,'dynamic'),(0x3d336f0,95,'three-byte')],strict=True)):
        if ((row['start'],row['end'])!=(va,va+n) or not row['comparison']['relocation_qualified']
                or len(row['relocations'])!=3):
            raise ValueError('required f64 extent or slots')
        windows.append(dict(id=WINDOW_PREFIX+format(va,'x'),component='abci',target='node115',
                     label=f'ABCI required f64 field with {key} key ({va:#x})',
                     start=va,end=va+n,target_body_sha256=row['target_body_sha256'],
                     source_kind='Rust 1.95.0 required f64 field in derived MessagePack writers',
                     boundary_basis='Whole FDE vs STT_FUNC, named callers, placed code and CFI',
                     source=dict(path=code,encoding='binary',offset=row['source_offset'],length=n,
                                 body_sha256=row['source_body_sha256']),
                     evidence=evidence,relocations=dict(path=evidence,pointer=['records',i,'relocations'])))
    return dict(windows=windows,evidence_sha256={code:bodies_sha,evidence:census_sha})
