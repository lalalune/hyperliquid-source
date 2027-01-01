"""Register Oracle copies, parents and the Option wrapper once per extent."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/'tools'))
from register_census_delta import sha, register

WINDOW_PREFIX = 'node115-oracle-receiver-'
D = 'research/work-items/RE-001-node115-oracle-receiver/'
OWNERS = {'rust-core':'dep-rust-core-02'}
LABEL = 'core drop_in_place of 432-byte Oracle layout with outlined tree destructor'
PLAN = [
    (0x44e2170,1859,0,38,'rust-core',LABEL),
    (0x3d91d30,1859,0,38,'rust-core',LABEL),
    (0x3d115f0,12,1859,1,'rust-core','core drop_in_place of optional annotation at +128'),
    *[(v,679,1871,23,'rust-core','core drop_in_place of 1296-byte clearinghouse layout with opaque child drops')
      for v in (0x302d8a0,0x3f40580,0x44e2fc0)]
]


def build_delta(records, bodies_sha, census_sha):
    body, doc = D+'bodies.bin', D+'census.json'
    windows = []
    for i, (r, plan) in enumerate(zip(records, PLAN, strict=True)):
        va, size, offset, fields, owner, label = plan
        if (r['start'],r['end'],r['source_offset']) != (va,va+size,offset):
            raise ValueError('wrong extent or source')
        if not r['comparison']['relocation_qualified'] or len(r['relocations']) != fields:
            raise ValueError('wrong comparison')
        if not r['target_body_sha256']: raise ValueError('empty target sha')
        profile = '16 CGUs, import limit 45' if offset == 0 else '16 CGUs'
        windows.append(dict(
            id=WINDOW_PREFIX+f'{va:x}', component='abci', target='node115', dependency=owner,
            start=va,end=va+size,target_body_sha256=r['target_body_sha256'],
            label=f'{label} ({va:#x})',
            boundary_basis='Complete #115 FDE, STT_FUNC, CFA program and descriptor or caller bindings',
            source_kind=f'Rust 1.95.0 sysroot drop over nested row layout, ThinLTO {profile}',
            source=dict(path=body,encoding='binary',offset=offset,length=size,body_sha256=r['source_body_sha256']),
            evidence=doc,relocations=dict(path=doc,pointer=['records',i,'relocations'])))
    return dict(windows=windows,evidence_sha256={body:bodies_sha,doc:census_sha})
