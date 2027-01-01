"""Register two physical BTreeMap drops sharing one Rust body."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/'tools'))
from register_census_delta import sha, register


WINDOW_PREFIX = 'node115-map-owner-tree-'
D = 'research/work-items/RE-001-node115-map-drop-owners/'
OWNERS = {'rust-alloc':'dep-rust-alloc-02'}


def build_delta(records, bodies_sha, census_sha):
    if not bodies_sha or not census_sha: raise ValueError('empty evidence sha')
    body, doc = D+'bodies.bin', D+'census.json'
    windows = []
    for i,(r,va) in enumerate(zip(records,(0x247b8b0,0x5249c70),strict=True)):
        if (r['start'],r['end'],r['source_offset'],r['source_body_sha256']) != (va,va+372,0,bodies_sha):
            raise ValueError('wrong extent or source')
        if not r['comparison']['relocation_qualified'] or len(r['relocations'])!=10:
            raise ValueError('wrong comparison')
        windows.append(dict(
            id=WINDOW_PREFIX+f'{va:x}', component='foundation', target='node115', dependency='rust-alloc',
            start=va,end=va+372,target_body_sha256=r['target_body_sha256'],
            label=f'alloc BTreeMap::drop of vector values, 328-byte rows, opaque payload drop ({va:#x})',
            boundary_basis='Complete #115 FDE, STT_FUNC, LSDA, CFA program and Result tail jump',
            source_kind='Rust 1.95.0 sysroot over layout stand-ins, ThinLTO 16 CGUs',
            source=dict(path=body,encoding='binary',offset=0,length=372,body_sha256=bodies_sha),
            evidence=doc,relocations=dict(path=doc,pointer=['records',i,'relocations'])))
    return dict(windows=windows,evidence_sha256={body:bodies_sha,doc:census_sha})
