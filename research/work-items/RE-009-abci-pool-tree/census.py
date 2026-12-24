"""The pool destructor only. Exclude the existing guard and lower peer."""
from pathlib import Path

WINDOW_PREFIX = 'node115-abci-pool-tree-'
D = 'research/work-items/' + Path(__file__).resolve().parent.name


def build_delta(records, bodies_sha, census_sha):
    row, = records
    report, code = D+'/census.json', D+'/bodies.bin'
    a = 0x524b5d0
    if (row['start'], row['end']) != (a, a+372) or not row['comparison']['relocation_qualified']:
        raise ValueError('tree extent or comparison')
    window = dict(
        id=WINDOW_PREFIX+format(a,'x'), component='evm', dependency='rust-alloc',
        target='node115', label='ABCI slot 31 EVM mempool BTreeMap destructor (0x524b5d0)',
        start=a, end=a+372, target_body_sha256=row['target_body_sha256'],
        source_kind='Rust 1.95.0 ThinLTO BTreeMap Drop with 352-byte transaction rows',
        boundary_basis='Full ELF FDE and STT_FUNC, EVM pool and root context calls, unwind match',
        source=dict(path=code, encoding='binary', offset=0, length=372,
                    body_sha256=row['source_body_sha256']),
        evidence=report, relocations=dict(path=report, pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={report:census_sha, code:bodies_sha})
