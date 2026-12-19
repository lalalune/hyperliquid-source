"""Register the checkpoint caller only."""
from pathlib import Path

D = 'research/work-items/' + Path(__file__).resolve().parent.name
WINDOW_PREFIX = 'node115-fp-abci-checkpoint-context-'


def build_delta(records,bodies_sha,census_sha):
    row, = records
    code, evidence = D+'/bodies.bin', D+'/census.json'
    if ((row['start'],row['end'])!=(0x421d2c0,0x421d729) or not row['comparison']['relocation_qualified']
            or len(row['relocations'])!=40):
        raise ValueError('block context extent or slots')
    window = dict(id=WINDOW_PREFIX+'421d2c0',component='abci',target='node115',
                  label='ABCI checkpoint block context (0x421d2c0)',
                  start=row['start'],end=row['end'],target_body_sha256=row['target_body_sha256'],
                  source_kind='Rust 1.95.0 derived MessagePack context with inline hardfork and optional transaction index',
                  boundary_basis='Whole FDE vs STT_FUNC, state writer edge, key data and placed CFI',
                  source=dict(path=code,encoding='binary',offset=0,length=1129,
                              body_sha256=row['source_body_sha256']),
                  evidence=evidence,relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window],evidence_sha256={code:bodies_sha,evidence:census_sha})
