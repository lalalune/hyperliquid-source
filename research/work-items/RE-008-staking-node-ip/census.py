"""Register only the parent writer. Helper bodies already have separate owners."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
START = 0x26a7330
WINDOW_PREFIX = 'node115-staking-node-ip-'


def build_delta(records, bodies_sha, census_sha):
    row, = records
    base = HERE.relative_to(ROOT).as_posix()
    src, ev = base + '/bodies.bin', base + '/census.json'
    window = dict(id=WINDOW_PREFIX + format(START, 'x'), component='staking', target='node115',
                  label='NodeIp pretty JSON item in CStaking disabled_node_ips (0x26a7330)',
                  start=START, end=row['end'], target_body_sha256=row['target_body_sha256'],
                  source=dict(path=src, encoding='binary', offset=0, length=806, body_sha256=bodies_sha),
                  source_kind='first-party clean-room rebuild', evidence=ev,
                  boundary_basis='Complete node 115 FDE, CStaking field path, ThinLTO STT_FUNC and CFI',
                  relocations=dict(path=ev, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={src: bodies_sha, ev: census_sha})
