"""Register three metadata drops sharing one source body and two distinct helpers."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/'tools'))
from register_census_delta import sha, register

WINDOW_PREFIX = 'node115-perp-meta-drop-'
D = 'research/work-items/RE-001-node115-perp-meta-copies/'
OWNERS = {'rust-core':'dep-rust-core-02', 'rust-alloc':'dep-rust-alloc-02'}
META = 'core drop_in_place of PerpMeta layout in clearinghouse root'
PLAN = [
    (0x3026520, 376, 0, 10, 'rust-core', META),
    (0x3f39080, 376, 0, 10, 'rust-core', META),
    (0x44e13c0, 376, 0, 10, 'rust-core', META),
    (0x458ea60, 841, 376, 13, 'rust-alloc', 'alloc VecDeque::drop for 72-byte metadata rows'),
    (0x4532b50, 356, 1217, 6, 'rust-core', 'core drop_in_place of VecDeque Dropper for 72-byte metadata rows'),
]


# Compared here, but registered by RE-001 slice-byte-map40: one window per extent.
ELSEWHERE = {0x4532b50}


def build_delta(records, bodies_sha, census_sha):
    body, doc = D+'bodies.bin', D+'census.json'
    windows = []
    for i, (r, plan) in enumerate(zip(records, PLAN, strict=True)):
        va, size, offset, fields, owner, label = plan
        if (r['start'],r['end'],r['source_offset']) != (va,va+size,offset):
            raise ValueError('wrong extent or source')
        if r['comparison']['relocation_qualified'] is not True or len(r['relocations']) != fields:
            raise ValueError('wrong comparison')
        profile = '16 CGUs' if offset == 0 else '4 CGUs, inline threshold 250'
        windows.append(dict(
            id=WINDOW_PREFIX+f'{va:x}', component='abci', target='node115', dependency=owner,
            start=va,end=va+size,target_body_sha256=r['target_body_sha256'],
            label=f'{label} ({va:#x})',
            boundary_basis='Complete #115 FDE, STT_FUNC, LSDA, CFA program and caller operands',
            source_kind=f'Rust 1.95.0 sysroot drop over nested row layout, ThinLTO {profile}',
            source=dict(path=body,encoding='binary',offset=offset,length=size,body_sha256=r['source_body_sha256']),
            evidence=doc,relocations=dict(path=doc,pointer=['records',i,'relocations'])))
    windows = [w for w in windows if w['start'] not in ELSEWHERE]
    return dict(windows=windows,evidence_sha256={body:bodies_sha,doc:census_sha})
