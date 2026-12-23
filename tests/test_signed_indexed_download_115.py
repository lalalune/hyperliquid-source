import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3912-signed-indexed-download'
spec = importlib.util.spec_from_file_location('signed_indexed_download_check', PACKET / 'check.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


@unittest.skipUnless((C.ROOT / C.U.TARGET).stat().st_size > 1 << 20, 'node #115 is not checked out')
class SignedIndexedDownload(unittest.TestCase):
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
            self.assertGreater(C.controls(start, doc, body, self.node), 50)

    def test_unwind_extent_and_instance(self):
        starts = list(self.parts)
        for start, other in zip(starts, starts[1:]):
            doc, body = self.parts[start]
            for change in (dict(unwind=dict(doc['unwind'], cfa='00')), dict(size=doc['size'] - 1)):
                with self.assertRaises(ValueError):
                    C.check(start, dict(doc, **change), body, self.node, quiet=True)
            with self.assertRaises(ValueError):
                C.check(other, doc, body, self.node, quiet=True)


if __name__ == '__main__':
    unittest.main()
