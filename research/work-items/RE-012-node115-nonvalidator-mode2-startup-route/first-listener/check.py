"""Run only an offline rebuilt hl-node, from an empty scratch directory."""
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
assert binary in [Path(x).resolve() for x in (
    'work/nv3927/before', 'src/hl-node/target/debug/hl-node', '/tmp/node2/debug/hl-node')]
cases = [
    ('Local', 4, 'unsupported chain'),
    ('Sandbox', 3, '0.0.0.0:4001'),
    ('Testnet', 4, 'verified node artifact required'),
    ('Mainnet', 4, 'verified node artifact required'),
]
misses = 0
with tempfile.TemporaryDirectory() as cwd:
    for chain, status, text in cases:
        result = subprocess.run([binary, '--chain', chain, 'run-non-validator'],
                                cwd=cwd, capture_output=True, text=True)
        ok = result.returncode == status and text in result.stderr and not result.stdout
        print(chain, status, text, '=>', result.returncode, result.stderr.strip(), ok)
        misses += not ok
        assert not list(sorted(Path(cwd).iterdir()))
print('mismatches', misses, '/', len(cases))
assert not misses
