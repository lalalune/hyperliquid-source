"""Project only the tested functions from this revision and the measured reader probes."""
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
FILE = Path('src/hl-node/src/checkpoint_root/evm_db_lt_hashes.rs')
TEST = Path('src/hl-node/tests/checkpoint_evm_rocksdb_root_115.rs')
BEFORE = 'b96fa773ea9311eedac4bd367ea0fc36997dbabd5e6786e7078eeb415e5568ad'
AFTER = 'a22b430d9c61e59103961177337613c3d6a345e9cd5b8ce444db37fe1b94986a'


def project(d, root):
    d.mkdir()
    src = (root / FILE).read_bytes()
    if sha256(src).hexdigest() != AFTER:
        raise ValueError('unexpected source revision')
    (d / 'after').write_bytes(src)
    subprocess.run(['patch', '-s', '-F0', '-p0', '-o', 'before.rs.txt', 'after', str(HERE / 'before.patch')],
                   cwd=d, check=True)
    if sha256((d / 'before.rs.txt').read_bytes()).hexdigest() != BEFORE:
        raise ValueError('unexpected preimage')
    for label, filename in [('before', 'before.rs.txt'), ('after', 'after')]:
        source = (d / filename).read_text(encoding="utf-8")
        body = source[source.index('pub const KECCAK_EMPTY'):source.index('pub fn encode_storage_row')].rsplit('///', 1)[0]
        imports = source[source.index('use std::'):source.index('use node115_abci')]
        imports += source[source.index('use serde::'):source.index('pub const KECCAK_EMPTY')].rsplit('///', 1)[0]
        (d / (label + '.rs')).write_text(imports + body, encoding="utf-8")
    shutil.copy2(WORK / 'RE-009-i3910-account-visitor/account.rs', d / 'account.rs')
    contract = (WORK / 'RE-009-i3910-contract-decoder/main.rs').read_text(encoding="utf-8")
    (d / 'contract.rs').write_text(contract[contract.index('use revm_bytecode::'):contract.index('mod rowerror;')], encoding="utf-8")
    for name in ('vectors.tsv', 'compare.rs'):
        shutil.copy2(HERE / name, d / name)


if __name__ == '__main__':
    project(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else Path('.'))
