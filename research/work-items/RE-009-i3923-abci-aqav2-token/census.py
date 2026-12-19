"""Register the checkpoint caller only."""
from pathlib import Path

D = 'research/work-items/' + Path(__file__).resolve().parent.name
WINDOW_PREFIX = 'node115-fp-abci-aqav2-token-'


def build_delta(records,bodies_sha,census_sha):
    row, = records
    code, evidence = D+'/bodies.bin', D+'/census.json'
    if ((row['start'],row['end'])!=(0x3c466b0,0x3c46965) or not row['comparison']['relocation_qualified']
            or len(row['relocations'])!=23):
        raise ValueError('token record extent or slots')
    window = dict(id=WINDOW_PREFIX+'3c466b0',component='abci',target='node115',
                  label='ABCI Aqav2 checkpoint token record (0x3c466b0)',
                  start=row['start'],end=row['end'],target_body_sha256=row['target_body_sha256'],
                  source_kind='Rust 1.95.0 derived MessagePack record with hex and binary addresses',
                  boundary_basis='Whole FDE vs STT_FUNC, state writer edge, key data and placed CFI',
                  source=dict(path=code,encoding='binary',offset=0,length=693,
                              body_sha256=row['source_body_sha256']),
                  evidence=evidence,relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window],evidence_sha256={code:bodies_sha,evidence:census_sha})
