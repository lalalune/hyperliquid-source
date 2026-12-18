"""One ABCI field. No credit for its child or shared runtime dependencies."""
from pathlib import Path

D = 'research/work-items/' + Path(__file__).resolve().parent.name
WINDOW_PREFIX = 'node115-fp-abci-priority-tracker-field-'


def build_delta(records, bodies_sha, census_sha):
    row, = records
    code, evidence = D+'/bodies.bin', D+'/census.json'
    if ((row['start'],row['end']) != (0x3d35550,0x3d35aed)
            or row['source_body_sha256'] != bodies_sha
            or not row['comparison']['relocation_qualified']
            or len(row['relocations']) != 45):
        raise ValueError('pt extent, digest or relocations')
    window = dict(id=WINDOW_PREFIX+'3d35550',component='abci',target='node115',
                  label='ABCI priority tracker pt checkpoint field (0x3d35550)',
                  start=row['start'],end=row['end'],target_body_sha256=row['target_body_sha256'],
                  source_kind='Rust 1.95.0 derived pt writer with borrowed sequence and typed delay fields',
                  boundary_basis='Whole .text FDE vs STT_FUNC, caller and CFI checked, 15 literals and 30 calls',
                  source=dict(path=code,encoding='binary',offset=0,length=1437,body_sha256=bodies_sha),
                  evidence=evidence,relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window],evidence_sha256={code:bodies_sha,evidence:census_sha})
