import struct
import tempfile
import unittest
from pathlib import Path

from tools.link_staking_action_decode_115 import (
    DIGEST, TARGET, _relative_relocations, generate, parse)


class LinkStakingActionDecode115Tests(unittest.TestCase):
    def test_index_11_reaches_link_staking_variant(self):
        summary, rows = parse(TARGET)
        self.assertEqual(summary['binary_sha256'], DIGEST)
        self.assertEqual(summary['decoder_fde'], ['0x2bd6140', '0x2bd8476'])
        self.assertEqual(summary['dispatch_arm_va'], '0x2bd6d56')
        self.assertEqual(summary['table_entry_bytes_hex'], '36d15c02')
        self.assertEqual(summary['table_entry_signed_rel32'], 39637302)
        self.assertEqual(summary['dispatch_sequence_bytes_hex'], '488d0dde39a3fd486304814801c8ffe0')
        self.assertEqual(summary['variant_name'], 'LinkStakingUserAction')
        self.assertEqual(summary['result_internal_tag'], '0x91')
        self.assertEqual(summary['field_count_argument'], 5)
        self.assertEqual(summary['field_names'], [
            'signatureChainId', 'hyperliquidChain', 'user', 'isFinalize', 'nonce'])
        self.assertTrue(summary['arm_bytes_hex'].endswith('b891000000e9bb150000'))
        self.assertEqual(len(rows), 10)

    def test_generation_is_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            generate(TARGET, out)
            before = {p.name: p.read_bytes() for p in out.iterdir()}
            generate(TARGET, out)
            after = {p.name: p.read_bytes() for p in out.iterdir()}
            self.assertEqual(before, after)

    def test_wrong_digest_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / 'wrong.bin'
            bad.write_bytes(TARGET.read_bytes() + b'changed')
            with self.assertRaisesRegex(ValueError, 'wrong node #115 digest'):
                parse(bad)

    def test_conflicting_relocation_and_second_rela_refused(self):
        slot = 0x6450ED8
        secs = [{'name': '.rela.dyn', 'offset': 0, 'size': 48}]
        conflicting = (struct.pack('<QQq', slot, 8, 0x1000)
                       + struct.pack('<QQq', slot, 8, 0x2000))
        with self.assertRaisesRegex(ValueError, 'conflicting relative'):
            _relative_relocations(conflicting, secs)
        identical = (struct.pack('<QQq', slot, 8, 0x1000)
                     + struct.pack('<QQq', slot, 8, 0x1000))
        self.assertEqual(_relative_relocations(identical, secs),
                         {slot: 0x1000})
        with self.assertRaisesRegex(ValueError, 'unsupported'):
            _relative_relocations(identical, secs + secs)
        with self.assertRaisesRegex(ValueError, 'unsupported'):
            _relative_relocations(
                identical, [{'name': '.rela.dyn', 'offset': 0, 'size': 25}])

    def test_non_native_rela_span_and_types_refused(self):
        slot = 0x6450ED8
        data = (struct.pack('<QQq', slot, 8, 0x1000)
                + struct.pack('<QQq', slot, 8, 0x1000))

        class MyInt(int):
            pass

        class MyBytes(bytes):
            pass

        class MyStr(str):
            pass

        class MyDict(dict):
            pass

        good = {'name': '.rela.dyn', 'offset': 0, 'size': 48}
        self.assertEqual(_relative_relocations(data, [good]),
                         {slot: 0x1000})
        bad = [
            # A negative offset wraps struct reads from the buffer
            # end; a negative size silently yields no relocations.
            (data, [{'name': '.rela.dyn', 'offset': -48, 'size': 48}]),
            (data, [{'name': '.rela.dyn', 'offset': 0, 'size': -24}]),
            (data, [{'name': '.rela.dyn', 'offset': False, 'size': 48}]),
            (data, [{'name': '.rela.dyn', 'offset': 0,
                     'size': MyInt(48)}]),
            (data, [{'name': '.rela.dyn', 'offset': 1 << 64, 'size': 0}]),
            (data, [{'name': '.rela.dyn', 'offset': 0, 'size': 72}]),
            (bytearray(data), [good]),
            (MyBytes(data), [good]),
            (data, [{'name': MyStr('.rela.dyn'), 'offset': 0,
                     'size': 48}]),
            (data, [MyDict(name='.rela.dyn', offset=0, size=48)]),
            (data, (good,)),
        ]
        for bad_data, bad_secs in bad:
            with self.subTest(data=type(bad_data).__name__,
                              secs=repr(bad_secs)):
                with self.assertRaisesRegex(ValueError, 'unsupported'):
                    _relative_relocations(bad_data, bad_secs)



class Surrogate1345Test(unittest.TestCase):
    def test_refuses_malformed_input_1345(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        from tools import link_staking_action_decode_115 as packet
        with self.assertRaisesRegex(ValueError, "generate"):
            packet.generate(Path('binary'), Path('\ud800'))
        with self.assertRaisesRegex(ValueError, "generate"):
            packet.generate(Path('binary'), '')
        with self.assertRaisesRegex(ValueError, "generate"):
            packet.generate(Path('\ud800'), Path('out'))
        with self.assertRaisesRegex(ValueError, "generate"):
            packet.generate('', Path('out'))
        with self.assertRaisesRegex(ValueError, "main"):
            packet.main(['\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            packet.main(['--out', '\ud800'])
        with self.assertRaisesRegex(ValueError, "main"):
            packet.main(['--out', ''])
        with self.assertRaisesRegex(ValueError, "main"):
            packet.main('--out')
        with self.assertRaises(SystemExit) as _help:
            packet.main(['--help'])
        self.assertEqual(_help.exception.code, 0)
class LyingMetaclassArgvTest(unittest.TestCase):
    def test_lying_metaclass_argv_refused(self):
        # Tuple membership compared the argv type with ==, so a
        # class whose metaclass __eq__ answers True for list
        # passed the exact-argv gate and its __iter__ spelled
        # the arguments argparse consumed.
        from tools import link_staking_action_decode_115 as packet

        class Meta(type):
            def __eq__(cls, other):
                return True

            __hash__ = type.__hash__

        class Fake(metaclass=Meta):
            def __iter__(self):
                return iter(['--help'])

        with self.assertRaisesRegex(ValueError, 'main'):
            packet.main(Fake())
        with self.assertRaisesRegex(ValueError, 'main'):
            packet.main('--out')
        with self.assertRaises(SystemExit) as help_exit:
            packet.main(['--help'])
        self.assertEqual(help_exit.exception.code, 0)


if __name__ == '__main__':
    unittest.main()
