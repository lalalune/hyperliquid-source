"""Replay and negative controls for RE-011-node115-evm-block-wrapper."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-node115-evm-block-wrapper'


class BlockWrapper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('evm_block_wrapper_115', PACKET / 'run.py')
        cls.run_module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.run_module)
        cls.census = cls.run_module.census
        cls.doc = cls.census.verify()      # bytes, extents, digests and one flipped byte per window
        cls.plan = json.loads((PACKET / 'plan.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-evm-block-wrapper/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/evm.rs', 'harness/l/src/fill0.rs', 'harness/l/src/fill1.rs', 'harness/l/src/fill2.rs', 'harness/l/src/fill3.rs', 'harness/l/src/lib.rs', 'harness/w/Cargo.toml', 'harness/w/src/lib.rs', 'offline.log', 'plan.json', 'run.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_totals(self):
        self.assertEqual([(w['start'], w['end'] - w['start'], w['component'], w['dependency']) for w in self.doc['windows']],
                         [(0x22eb000, 253, 'evm', None), (0x4212b50, 253, 'evm', None), (0x5af7a60, 253, 'evm', None)])
        self.assertEqual(len({w['body_sha256'] for w in self.doc['windows']}), 1)
        self.assertEqual(self.doc['raw_equal_bytes'], 636)

    def test_no_stand_in_is_credited(self):
        for w in self.doc['windows']:
            self.assertNotRegex(w['symbol'], self.plan['stand_ins'], hex(w['start']))

    def test_attribution(self):
        att, plan = self.run_module.attribution, self.plan
        rec = '<evm_ser::evm::m_readprecompileresult::ReadPrecompileResult as serde_core::ser::Serialize>::serialize::<&mut X>'
        self.assertEqual(att(rec, plan, [b'body ..OutOfGas..']), ('evm', None))
        self.assertEqual(att(rec, plan, [b'struct PerpDex']), (None, None))
        self.assertEqual(att('<evm_ser_wire::BodyWire as serde_core::ser::Serialize>::serialize::<&mut X>', plan, [b'ommers']), (None, None))
        self.assertEqual(att('<evm_ser::evm::m_readprecompileinput::InputPeer as serde_core::ser::Serialize>::serialize::<X>', plan, [b'input']), (None, None))
        blk = '<evm_ser::evm::m_evmblock::EvmBlock as serde_core::ser::Serialize>::serialize::<&mut X>'
        self.assertEqual(att(blk, plan, [b'Reth115gastovalue']), ('evm', None))
        self.assertEqual(att(blk, plan, [b'Legacy']), (None, None))
        self.assertEqual(att('const_hex::encode_inner::<false: bool, true: bool>', plan, []), ('foundation', 'vendored-crates'))

    def test_registered_rows_equal_the_packet(self):
        rows = {w['start']: w for w in self.census.byte_progress.load_registry(ROOT)['windows']}
        for w in self.doc['windows']:
            row, = packet_rows(ROOT, [rows[w['start']]], PACKET.name)
            self.assertEqual((row['end'], row['source']['body_sha256'], row.get('dependency'), row['component']),
                             (w['end'], w['body_sha256'], w['dependency'], w['component']))


if __name__ == '__main__':
    unittest.main()
