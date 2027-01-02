#!/usr/bin/env python3
"""prepare.py <new directory>: copy the JSON reader harness and apply the edits that this body needs."""
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
WIRE = '#[derive(De)]\npub enum EvmBlockWire { Reth115(SealedBlockWire) }\n'


def prepare(out):
    shutil.copytree(ITEMS / 'RE-011-node115-evm-json-readers/harness', out, ignore=shutil.ignore_patterns('target'))
    # serde_json 1.0.152, as in RE-011-evm-block-json-22eb590.
    for path in [out / 'Cargo.toml', out / 'Cargo.lock', *sorted(out.glob('*/Cargo.toml'))]:
        text = path.read_text().replace('../../../../../src/', f'{ROOT}/src/').replace('../../../../', f'{ROOT}/')
        text = text.replace('src/node-runtime/vendor/serde_json-1.0.154', 'src/global-constants/vendor/serde_json-1.0.152')
        path.write_text(text.replace('1.0.154', '1.0.152'))

    def edit(name, old, new):
        path = out / 'l/src' / name
        text = path.read_text()
        if text.count(old) != 1:
            raise ValueError(f'{name}: expected one {old!r}')
        path.write_text(text.replace(old, new))

    # The wire enum gets a module, and so a codegen unit, of its own.
    edit('node.rs', WIRE, 'pub use block_wire::EvmBlockWire;\npub mod block_wire {\nuse crate::SealedBlockWire;\n'
         'use serde::Deserialize as De;\n' + WIRE + '}\n')
    # Keep both error drops addressable next to the reader (device of RE-011-evm-block-json-22eb590).
    node = out / 'l/src/node.rs'
    node.write_text(node.read_text() + (ITEMS / 'RE-011-evm-block-json-22eb590/retain.rs').read_text())
    edit('lib.rs', 'pub fn exercise_all(b: &[u8]) {\n', 'pub fn exercise_all(b: &[u8]) {\n    node::keep_errors::<u8>();\n')
    (out / 'l/tests').mkdir()
    shutil.copy(HERE / 'checks.rs', out / 'l/tests/block_json.rs')


if __name__ == '__main__':
    prepare(Path(sys.argv[1]))
