"""Register the large state owner."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/'tools'))
from register_census_delta import sha, register

WINDOW_PREFIX = 'node115-large-state-owner-'
D = 'research/work-items/RE-001-node115-large-state-owner/'
OWNERS = {'rust-core':'dep-rust-core-02'}
PLAN = [(v,3627,0,95,'rust-core','core drop_in_place of 0x42c8-byte state with opaque leaf calls')
        for v in (0x3d14c80,)]


def build_delta(records, bodies_sha, census_sha):
    body, doc = D+'bodies.bin', D+'census.json'
    windows = []
    for i, (r, plan) in enumerate(zip(records, PLAN, strict=True)):
        va, size, offset, fields, owner, label = plan
        if (r['start'],r['end'],r['source_offset']) != (va,va+size,offset):
            raise ValueError('wrong extent or source')
        if r['comparison']['relocation_qualified'] is not True or len(r['relocations']) != fields:
            raise ValueError('wrong comparison')
        profile = '16 CGUs, v0 symbols'
        windows.append(dict(
            id=WINDOW_PREFIX+f'{va:x}', component='abci', target='node115', dependency=owner,
            start=va,end=va+size,target_body_sha256=r['target_body_sha256'],
            label=f'{label} ({va:#x})',
            boundary_basis='Complete #115 FDE, STT_FUNC, CFA program and descriptor or caller bindings',
            source_kind=f'Rust 1.95.0 sysroot drop over nested row layout, ThinLTO {profile}',
            source=dict(path=body,encoding='binary',offset=offset,length=size,body_sha256=r['source_body_sha256']),
            evidence=doc,relocations=dict(path=doc,pointer=['records',i,'relocations'])))
    return dict(windows=windows,evidence_sha256={body:bodies_sha,doc:census_sha})
