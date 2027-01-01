"""Register the error result and clearinghouse row once per extent."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/'tools'))
from register_census_delta import sha, register

WINDOW_PREFIX = 'node115-clearinghouse-vector-'
D = 'research/work-items/RE-001-node115-clearinghouse-vector/'
OWNERS = {'rust-core':'dep-rust-core-02'}
PLAN = [
    (0x3f28f40,254,0,8,'rust-core','core Result drop for Vec of 1296-byte rows and serde_json error'),
    (0x3d93110,982,254,30,'rust-core','core clearinghouse row drop with inline metadata and three opaque children'),
]


# Compared here, but another packet registered the extent first: one window per extent.
ELSEWHERE = {0x3f28f40}


def build_delta(records, bodies_sha, census_sha):
    body, doc = D+'bodies.bin', D+'census.json'
    windows = []
    for i, (r, plan) in enumerate(zip(records, PLAN, strict=True)):
        va, size, offset, fields, owner, label = plan
        if (r['start'],r['end'],r['source_offset']) != (va,va+size,offset):
            raise ValueError('wrong extent or source')
        if not r['comparison']['relocation_qualified'] or len(r['relocations']) != fields:
            raise ValueError('wrong comparison')
        if len(r['target_body_sha256']) != 64 or any(c not in '0123456789abcdef' for c in r['target_body_sha256']):
            raise ValueError('malformed sha256')
        profile = '16 CGUs, import limit 45'
        windows.append(dict(
            id=WINDOW_PREFIX+f'{va:x}', component='foundation' if i==0 else 'abci', target='node115', dependency=owner,
            start=va,end=va+size,target_body_sha256=r['target_body_sha256'],
            label=f'{label} ({va:#x})',
            boundary_basis='Complete #115 FDE, STT_FUNC, CFA program and descriptor or caller bindings',
            source_kind=f'Rust 1.95.0 sysroot drop over nested row layout, ThinLTO {profile}',
            source=dict(path=body,encoding='binary',offset=offset,length=size,body_sha256=r['source_body_sha256']),
            evidence=doc,relocations=dict(path=doc,pointer=['records',i,'relocations'])))
    windows = [w for w in windows if w['start'] not in ELSEWHERE]
    return dict(windows=windows,evidence_sha256={body:bodies_sha,doc:census_sha})
