"""#3912. The cleanup layout explains the drift but cannot earn a match."""
from contextlib import redirect_stdout
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / 'research/work-items/RE-010-node115-action-wire-open-readers/multisig'


class MultiSigPayload(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('trace_multisig', P / 'trace.py')
        global trace
        trace = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(trace)
        cls.node = trace.close.Node()
        cls.image = trace.rebuild.Image(cls.node.data)
        cls.case, cls.source = next((c, b) for c, b in trace.compare.stored() if c['key'] == 'multisig')
        cls.body = cls.image.body(trace.START)
        cls.data = json.loads((P / 'bindings.json').read_bytes())
        cls.raw = (P / 'helpers.bin').read_bytes()

    def test_replay(self):
        p = subprocess.run([sys.executable, '-B', str(P / 'trace.py')], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.stdout, (P / 'trace.log').read_text())
        self.assertIn('70 fixed bytes and the LSDA differ', p.stdout)
        self.assertIn('837 instructions, 105 direct branches, 15 switch entries, 57 calls', p.stdout)
        self.assertEqual(p.stdout.count('LSDA ('), 3)
        self.assertIn('19 / 21', p.stdout)

    def test_changed_cleanup_or_edge(self):
        for offset in (4223, 4424, 4445, 4456, 4497):
            raw = bytearray(self.source)
            raw[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                trace.flow(self.node, raw, self.body, self.case['fields'], self.data['refs']['423'][1])
        with self.assertRaisesRegex(ValueError, 'operands'):
            trace.flow(self.node, self.source, self.body, self.case['fields'][:-1], self.data['refs']['423'][1])

    def test_wrong_exception_destination(self):
        frame = trace.compare.frame(self.node.unwind.frame(trace.START))
        raw = bytearray.fromhex(frame['lsda'])
        # Change the low seven bits of the 4464 landing offset in the allocation-error row.
        index = raw.index(bytes([0xa9, 0x20, 16, 0xf0, 0x22, 0]))
        raw[index + 3] ^= 1
        frame['lsda'] = raw.hex()
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, 'LSDA row'):
            trace.exceptions(self.case['frame'], frame, [4147])

    def test_flat_user_and_corrupt_referents(self):
        for problem in ('flat', 'literal', 'switch', 'helper', 'nested'):
            data, raw = deepcopy(self.data), bytearray(self.raw)
            refs = data['refs']
            user = data['helpers'][refs['1376'][1]]
            if problem == 'flat':
                refs['1376'] = refs['1943'] = refs['1267']
            elif problem == 'literal':
                refs['546'][1] = '00' + refs['546'][1][2:]
            elif problem == 'switch':
                refs['423'][1][0] = 1601
            elif problem == 'nested':
                user['children']['74'] = refs['1376'][1]
            else:
                raw[user['offset']] ^= 1
            with self.subTest(problem=problem), redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
                trace.bindings(self.node, self.image, self.case['fields'], data, raw)

    def test_missing_action_helper(self):
        # The standalone process imports trace.py from this packet.
        run = subprocess.run([sys.executable, '-B', str(P / 'missing.py')], cwd=ROOT,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout, (P / 'missing.log').read_text())
        self.assertIn('74 bytes, 62 fixed', run.stdout)
        self.assertIn('70 fixed bytes and LSDA still differ', run.stdout)

    def test_missing_action_controls(self):
        from unittest.mock import patch
        spec = importlib.util.spec_from_file_location('missing_action', P / 'missing.py')
        verifier = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {'trace': trace}):
            spec.loader.exec_module(verifier)
        proof = json.loads((P / 'missing.json').read_bytes())
        for problem in ('return', 'field', 'frame', 'text', 'old body'):
            bad, data = deepcopy(proof), deepcopy(self.data)
            if problem == 'return':
                body = bytearray.fromhex(bad['body'])
                body[65] ^= 1
                bad['body'] = body.hex()
            elif problem == 'field':
                bad['fields'][0][0] += 1
            elif problem == 'frame':
                bad['frame']['cfa'] = ''
            elif problem == 'text':
                data['refs']['2900'][1] = '00'
            else:
                old = data['helpers'][data['refs']['2072'][1]]
                bad['body'] = self.raw[old['offset']:old['offset']+old['size']].hex()
            with self.subTest(problem=problem), self.assertRaises(ValueError):
                verifier.check(self.node, self.image, bad, data, self.raw)
