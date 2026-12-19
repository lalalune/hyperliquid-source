"""One ABCI sequence. No credit for its elements or shared runtime dependencies."""
from pathlib import Path

D = 'research/work-items/' + Path(__file__).resolve().parent.name
WINDOW_PREFIX = 'node115-fp-abci-ust-sequence-'


def build_delta(records, bodies_sha, census_sha):
    row, = records
    code, evidence = D+'/bodies.bin', D+'/census.json'
    if ((row['start'],row['end']) != (0x4180ab0,0x4181255)
            or row['source_body_sha256'] != bodies_sha
            or not row['comparison']['relocation_qualified']
            or len(row['relocations']) != 26):
        raise ValueError('ust extent, digest or relocations')
    window = dict(id=WINDOW_PREFIX+'4180ab0',component='abci',target='node115',
                  label='ABCI ust sequence (0x4180ab0)',
                  start=row['start'],end=row['end'],target_body_sha256=row['target_body_sha256'],
                  source_kind='Rust 1.95.0 borrowed sequence with hex keys and borrowed user states',
                  boundary_basis='Whole .text FDE vs STT_FUNC, caller and CFI checked, 25 calls and panic location',
                  source=dict(path=code,encoding='binary',offset=0,length=1957,body_sha256=bodies_sha),
                  evidence=evidence,relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window],evidence_sha256={code:bodies_sha,evidence:census_sha})
