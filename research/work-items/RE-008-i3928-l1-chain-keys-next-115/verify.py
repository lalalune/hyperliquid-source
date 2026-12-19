"""Rebuild probe.rs and compare the #115 Copied<Chain<Map<L1 Iter, key>, ..>>::next at 0x3d3af50.

Reuses the RE-008 staking batch-1 rlib verifier (double build, relocation
binding, byte, destination and source negative controls).

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    'staking_identity_batch_1', HERE.parent / 'RE-008-node115-staking-identity-batch-1/verify.py')
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)
require = base.require
PLT32 = base.PLT32

FLAGS = [
    '--edition=2024',
    '--crate-type=rlib',
    '--crate-name=p',
    '-Copt-level=3',
    '-Coverflow-checks=yes',
    '-Ccodegen-units=16',
    '-Crelocation-model=pic',
]
NAME = 'l1_chain_keys_copied_next'
SYMBOL = 'core..iter..adapters..copied..Copied'

base.HERE = HERE
base.FLAGS = FLAGS
base.FUNCTIONS = {
    NAME: (0x3D3AF50, 0x3D3B01E, [
        (0x16, PLT32, 'btree..map..Iter', 0x37C5BA0, 'btree_map::Iter::next (first half)'),
        (0xC1, PLT32, 'btree..map..Iter', 0x37C5BA0, 'btree_map::Iter::next (second half)'),
    ]),
}
base.SOURCE_CONTROLS = [
    (NAME, 'pub struct Row(pub [u64; 8]);', 'pub struct Row(pub [u64; 9]);'),
    (NAME, '    Small(vec_deque::Iter<\'a, (K, V)>),\n    Large(btree_map::Iter<\'a, K, V>),',
     '    Large(btree_map::Iter<\'a, K, V>),\n    Small(vec_deque::Iter<\'a, (K, V)>),'),
    (NAME, '.map(|(k, _)| k).chain(b.iter().map(|(k, _)| k))', '.map(|(k, _)| k).chain(b.iter().map(|(k, _)| k).take(3))'),
]


def build(source):
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        (folder / 'probe.rs').write_text(source)
        subprocess.run(['rustc', '+1.95.0', *FLAGS, 'probe.rs', '-o', 'libp.rlib'],
                       cwd=folder, check=True, capture_output=True, text=True)
        objects = [base.Object(m) for m in base.members((folder / 'libp.rlib').read_bytes())]
    hits = []
    for obj in objects:
        for sym in obj.symbols:
            if SYMBOL in sym[0] and sym[0].endswith('E') and '4next17h' in sym[0]:
                res = obj.function(sym[0])
                if res is not None:
                    hits.append(res)
    require(len(hits) == 1, f'one Copied::next definition, got {len(hits)}')
    return {NAME: hits[0]}


base.build = build

if __name__ == '__main__':
    base.main()
