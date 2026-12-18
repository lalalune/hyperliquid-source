"""Target-grounded state-dispatch and error-precedence controls for #3927."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-runtime-low-http-poll'
spec = importlib.util.spec_from_file_location('http_poll', PACKET / 'verify.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class HttpPoll(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = m.load_image()

    def test_native_dispatch_and_error_precedence(self):
        result = m.audit(self.image)
        self.assertEqual(result['end']-result['start'],801)
        self.assertEqual(result['state_targets'],[0x2ae1388,0x2ae15ed,0x2ae15e0,0x2ae1566])
        self.assertEqual(result['direct_calls'][0x2ae1586],result['direct_calls'][0x2ae1639])

    def test_each_control_byte_is_observed(self):
        self.assertGreater(m.controls(self.image),200)

    def test_valid_but_wrong_drop_destination_rejected(self):
        # Redirect the normal child drop to the known RouterInner drop.
        import struct
        raw=struct.pack('<i',0x2ab04c0-(0x2ae1586+5))
        with self.assertRaises(ValueError):
            m.audit(self.image,{0x2ae1587+i:b for i,b in enumerate(raw)})

    def test_pending_cannot_be_relabelled_complete(self):
        with self.assertRaises(ValueError):
            m.audit(self.image,{0x2ae1579:1})
