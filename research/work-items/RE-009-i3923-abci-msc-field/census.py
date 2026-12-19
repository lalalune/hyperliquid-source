"""Register the checkpoint caller only."""
from pathlib import Path

D = 'research/work-items/' + Path(__file__).resolve().parent.name
WINDOW_PREFIX = 'node115-fp-abci-msc-field-'


def build_delta(records,bodies_sha,census_sha):
    row, = records
    code, evidence = D+'/bodies.bin', D+'/census.json'
    if ((row['start'],row['end'])!=(0x3d30050,0x3d30456) or not row['comparison']['relocation_qualified']
            or len(row['relocations'])!=26):
        raise ValueError('msc field extent or slots')
    window = dict(id=WINDOW_PREFIX+'3d30050',component='abci',target='node115',
                  label='ABCI checkpoint msc field (0x3d30050)',
                  start=row['start'],end=row['end'],target_body_sha256=row['target_body_sha256'],
                  source_kind='Rust 1.95.0 derived MessagePack field with duration, flags, uints and a user map',
                  boundary_basis='Whole FDE vs STT_FUNC, state writer edge, key data and placed CFI',
                  source=dict(path=code,encoding='binary',offset=0,length=1030,
                              body_sha256=row['source_body_sha256']),
                  evidence=evidence,relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window],evidence_sha256={code:bodies_sha,evidence:census_sha})
