import importlib.util
from pathlib import Path
import sys
import types
import unittest


def load_module():
    """Load decimal96_rust with its native sibling stubbed out.

    The stub mirrors only the surface controls() uses: mapped/sections/
    parameters/limb_relation/need/analyze. analyze always rejects, as the
    lower-layer counterfactual controls require.
    """
    native = types.ModuleType('decimal96')
    native.ROOT = Path('/tmp')
    native.COMPONENT = Path('/tmp')
    native.PACKET = Path('/tmp')
    native.sections = lambda data: []
    native.mapped = lambda data, secs, va, n: (0, None)
    native.parameters = lambda data: bytes(data[:8])
    native.limb_relation = lambda *args: args[-1]

    def need(condition, message):
        if not condition:
            raise ValueError(message)

    def analyze(data, authenticate=True):
        raise ValueError('rejected')

    native.need = need
    native.analyze = analyze
    previous = sys.modules.get('decimal96')
    sys.modules['decimal96'] = native
    try:
        path = Path(__file__).resolve().parents[1] / 'tools' / 'decimal96_rust.py'
        spec = importlib.util.spec_from_file_location('decimal96_rust_under_test', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if previous is None:
            del sys.modules['decimal96']
        else:
            sys.modules['decimal96'] = previous


class ControlsExactBytesTests(unittest.TestCase):
    def test_controls_requires_exact_bytes(self):
        module = load_module()

        class BytesSubclass(bytes):
            pass

        # Mutable / subclass / view buffers are not the exact captured
        # image bytes controls() counterfactuals are derived from.
        for data in (bytearray(b'\x01' * 16), BytesSubclass(b'\x01' * 16),
                     memoryview(b'\x01' * 16)):
            with self.assertRaises(TypeError):
                module.controls(data)
        self.assertEqual(len(module.controls(b'\x01' * 16)), 2)


if __name__ == '__main__':
    unittest.main()
