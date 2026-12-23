"""One FeeTracker sequence. No credit for its elements or shared runtime dependencies."""
from pathlib import Path

D = 'research/work-items/' + Path(__file__).resolve().parent.name
WINDOW_PREFIX = 'node115-fp-fees-referral-sequence-'


def build_delta(records, bodies_sha, census_sha):
    row, = records
    code, evidence = D+'/bodies.bin', D+'/census.json'
    if ((row['start'],row['end']) != (0x413d530,0x413dad5)
            or row['source_body_sha256'] != bodies_sha
            or not row['comparison']['relocation_qualified']
            or len(row['relocations']) != 21):
        raise ValueError('code_to_referrer extent, digest or relocations')
    window = dict(id=WINDOW_PREFIX+'413d530',component='fees',target='node115',
                  label='FeeTracker code_to_referrer sequence (0x413d530)',
                  start=row['start'],end=row['end'],target_body_sha256=row['target_body_sha256'],
                  source_kind='Rust 1.95.0 hybrid map with String and 20-byte hex identifier',
                  boundary_basis='Whole .text FDE vs STT_FUNC, caller and CFI checked, 20 calls and panic location',
                  source=dict(path=code,encoding='binary',offset=0,length=1445,body_sha256=bodies_sha),
                  evidence=evidence,relocations=dict(path=evidence,pointer=['records',0,'relocations']))
    return dict(windows=[window],evidence_sha256={code:bodies_sha,evidence:census_sha})
