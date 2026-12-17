import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-elf-init-atexit'
spec = importlib.util.spec_from_file_location('init_atexit', PACKET / 'replay.py')
init = importlib.util.module_from_spec(spec)
spec.loader.exec_module(init)


class RegistrationTests(unittest.TestCase):
    def test_sites_and_callbacks(self):
        rows, counts = init.scan((ROOT / 'artifacts/node/115/hl-node').read_bytes())
        self.assertEqual(init.render(rows), (PACKET / 'sites.tsv').read_text())
        self.assertEqual(counts, dict(wrappers=28, direct_sites=284, wrapper_sites=240))
        self.assertEqual(set(range(168)) - {r[0] for r in rows}, {0, 1, 2, 98, 104, 138, 167})
        self.assertEqual(len({r[3] for r in rows}), 524)
        self.assertEqual(len({r[6] for r in rows if r[5] == 'address'}), 118)
        self.assertEqual(len({r[7] for r in rows if r[7]}), 449)
        self.assertEqual(sum(r[5] == 'load' for r in rows), 230)
        self.assertEqual(sum(r[6] == 0x5d36020 for r in rows), 131)
        self.assertIn((73, 0x6006fd0, 0x60063f0, 0x6006a74, 'call',
                       'address', 0x5ffd260, 0x6505480), rows)

    def test_digest(self):
        with self.assertRaisesRegex(ValueError, 'wrong #115'):
            init.scan(b'')

    def test_clobbers_and_partial_writes(self):
        # Synthetic SysV snippets. A call kills RSI, a partial write invalidates RBX.
        for prefix, error in [('488d3500000000e800000000', 'volatile'),
                              ('488d1d00000000b3014889de', 'unsupported')]:
            code = init.decode(bytes.fromhex(prefix + 'c3'), 0)
            pred, _ = init.graph(code, 0)
            with self.assertRaisesRegex(ValueError, error):
                init.argument(code, pred, 0, max(code), 'rsi')

    def test_branch_join(self):
        # One path clears ESI and the second computes a different non-null address.
        code = init.decode(bytes.fromhex('750431f6eb07488d3500000000c3'), 0)
        pred, _ = init.graph(code, 0)
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            init.argument(code, pred, 0, max(code), 'rsi')

    def test_relative_object_control(self):
        # Replay the slot 73 slice with an altered LEA displacement.
        start, pc = 0x6006a1d, 0x6006a74
        data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        section = next(s for s in init.sections(data) if s['name'] == '.text')
        offset = section['offset'] + start - section['address']
        buf = bytearray(data[offset:offset+pc-start+5])
        for mutation, expected in [(0, 0x6505480), (1, 0x6505481)]:
            buf[0x6006a31-start] ^= mutation
            code = init.decode(bytes(buf), start)
            pred, _ = init.graph(code, start)
            self.assertEqual(init.argument(code, pred, start, pc, 'rsi'), ('address', expected))
