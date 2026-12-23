import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'chain_call_context', ROOT / 'tools/re015_chain_call_context_115.py')
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


class TestChainCallContext(unittest.TestCase):
    def test_call_key_literal_and_fde(self):
        report = module.extract(module.TARGET.read_bytes())
        self.assertEqual(report['caller']['direct_call_site'], 0x24062c7)
        self.assertEqual(report['caller']['codec_entry'], 0x2674b80)
        self.assertEqual(report['map_key']['text'], 'hyperliquidChain')
        self.assertEqual(report['map_key']['marker'], 0xb0)
        self.assertEqual(report['caller']['fde'], {'start': 0x2406120, 'end': 0x24064e4})

    def test_rejects_wrong_target_digest(self):
        with self.assertRaisesRegex(ValueError, 'target digest mismatch'):
            module.extract(b'not the pinned artifact')

    def test_rejects_inexact_binary_types(self):
        class BytesSubclass(bytes):
            pass

        for value in (bytearray(b'not the pinned artifact'),
                      memoryview(b'not the pinned artifact'),
                      BytesSubclass(b'not the pinned artifact'),
                      'not the pinned artifact'):
            with self.subTest(type=type(value).__name__):
                with self.assertRaisesRegex(ValueError, 'extract requires exact bytes binary'):
                    module.extract(value)


class DeletedModuleFieldTests(unittest.TestCase):
    def test_deleted_module_fields_refused(self):
        data = module.TARGET.read_bytes()
        self.assertEqual(module.extract(data)['map_key']['text'], 'hyperliquidChain')
        for field in ('TARGET_SHA256', 'TEXT_SPANS', 'CALL_SITE', 'CALL_TARGET',
                      'FDE_RANGE', 'KEY_VA', 'KEY_BYTES'):
            saved = getattr(module, field)
            delattr(module, field)
            try:
                with self.assertRaisesRegex(ValueError, 'missing field'):
                    module.extract(data)
            finally:
                setattr(module, field, saved)


class TamperedPinnedConstantsTests(unittest.TestCase):
    def test_tampered_pinned_constants_refused_2045(self):
        # KEY_BYTES=b'h' reported map key 'h' under the fixstr(16)
        # marker; TEXT_SPANS={} crashed raw with KeyError; a
        # rebound digest spelled another binary as the target.
        saved = (module.KEY_BYTES, module.TEXT_SPANS,
                 module.TARGET_SHA256)
        try:
            for field, bad in (('KEY_BYTES', b'h'),
                               ('TEXT_SPANS', {}),
                               ('TARGET_SHA256', '0' * 64)):
                setattr(module, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        module.extract(b'not the pinned artifact')
                finally:
                    setattr(module, field,
                            saved[('KEY_BYTES', 'TEXT_SPANS',
                                   'TARGET_SHA256').index(field)])
        finally:
            module.KEY_BYTES, module.TEXT_SPANS, \
                module.TARGET_SHA256 = saved
        # Intact constants keep the original outcome.
        with self.assertRaisesRegex(ValueError, 'target digest mismatch'):
            module.extract(b'not the pinned artifact')


if __name__ == '__main__':
    unittest.main()
