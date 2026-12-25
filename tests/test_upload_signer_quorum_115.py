import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3912-upload-signer-quorum'
spec = importlib.util.spec_from_file_location('upload_signer_quorum_check', PACKET / 'check.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


@unittest.skipUnless((C.ROOT / C.U.TARGET).stat().st_size > 1 << 20, 'node #115 is not checked out')
class UploadSignerQuorum(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node, cls.parts, at = C.Node(), {}, 0
        doc, code = json.loads((PACKET / 'records.json').read_text()), (PACKET / 'body.bin').read_bytes()
        for start, (size, *_) in C.TARGETS.items():
            cls.parts[start] = doc['functions'][f'{start:#x}'], code[at:at+size]
            at += size

    def test_replay_and_controls(self):
        for start, (doc, body) in self.parts.items():
            C.check(start, doc, body, self.node, quiet=True)
            self.assertGreater(C.controls(start, doc, body, self.node), 15)

    def test_unwind_extent_and_identity(self):
        start = 0x14c2d90
        doc, body = self.parts[start]
        for change in (dict(unwind=dict(doc['unwind'], cfa='00' * 8)), dict(size=doc['size'] - 1)):
            with self.assertRaises(ValueError):
                C.check(start, dict(doc, **change), body, self.node, quiet=True)
        with self.assertRaises(ValueError):
            C.check(start, doc, body[:-1] + bytes([body[-1] ^ 1]), self.node, quiet=True)


if __name__ == '__main__':
    unittest.main()
