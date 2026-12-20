"""REA launcher config/version readers: one validated shape.

tools/rea.py is the reader that selects the binary and the runtime, yet
load_config accepted any JSON shape and supported_node any digit
spelling: an int preferred_node crashed find_node with a TypeError, a
list default_target was unhashable in main, an escaping or alias-spelled
target path could never equal its manifest entry, two targets could name
one file under case-folded spellings, and a 5000-digit Node version
crashed int() instead of reading as unsupported. The live config and the
canonical ``node --version`` line are the positive controls.
"""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
spec = importlib.util.spec_from_file_location(
    'hl_rea_config_validation', Path(__file__).resolve().parents[1] / 'tools/rea.py')
rea = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rea)


def _load(value):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'rea.json'
        if isinstance(value, bytes):
            path.write_bytes(value)
        else:
            path.write_text(value if isinstance(value, str) else json.dumps(value),
                            encoding='utf-8')
        return rea.load_config(path)


class ConfigShapeTests(unittest.TestCase):
    def test_live_config_loads_byte_identical_values(self):
        live = rea.ROOT / 'config/rea.json'
        self.assertEqual(rea.load_config(live),
                         json.loads(live.read_text(encoding='utf-8')))

    def test_partial_and_unknown_fields_stay_tolerated(self):
        # Missing fields keep the consumers' own errors; unknown fields
        # stay forward-compatible.
        self.assertEqual(_load({'version': '7.2.0', 'future': {'x': 1}}),
                         {'version': '7.2.0', 'future': {'x': 1}})
        self.assertEqual(_load({}), {})

    def test_malformed_shapes_rejected(self):
        cases = [
            [1, 2], 'text', 7, None, True,
            {'package': ''}, {'package': ['rea-agents']},
            {'version': ' 7.2.0 '}, {'version': 720}, {'version': ''},
            {'provider': ['ghidra']}, {'provider': 'ghidra\n'},
            {'policy': ['static']},
            {'preferred_node': 24}, {'preferred_node': 'v24.22.1'},
            {'preferred_node': '024.22.01'}, {'preferred_node': '24.22'},
            {'preferred_node': '24.22.1.0'}, {'preferred_node': ''},
            {'targets': ['115']}, {'targets': {}},
            {'targets': {'115': '../outside'}},
            {'targets': {'115': '/abs/hl-node'}},
            {'targets': {'115': './artifacts/node/115/hl-node'}},
            {'targets': {'115': 'artifacts//node/115/hl-node'}},
            {'targets': {'115': 'artifacts/node/115/hl-node/'}},
            {'targets': {'115': 'artifacts\\node\\115\\hl-node'}},
            {'targets': {'115': 115}},
            {'targets': {'': 'artifacts/node/115/hl-node'}},
            {'targets': {'115': 'artifacts/node/115/hl-node',
                         'visor': 'Artifacts/node/115/hl-node'}},
            {'targets': {'115': 'a/b'}, 'default_target': 'visor'},
            {'targets': {'115': 'a/b'}, 'default_target': ['115']},
            {'profiles': ['native-smoke']},
            {'profiles': {'x': ['disabled_analyzers']}},
            {'profiles': {'x': {'disabled_analyzers': 'Decompiler'}}},
            {'profiles': {'x': {'disabled_analyzers': ['A,B']}}},
            {'profiles': {'x': {'disabled_analyzers': ['A', 'A']}}},
            {'profiles': {'x': {'disabled_analyzers': ['']}}},
            {'profiles': {'x': {'disabled_analyzers': [['A']]}}},
            {'profiles': {'x': {'coverage': 3}}},
        ]
        for case in cases:
            with self.subTest(case=repr(case)[:70]):
                with self.assertRaises(ValueError):
                    _load(case)

    def test_non_json_numbers_and_duplicate_keys_rejected(self):
        for text in ('{"version": "7.2.0", "x": NaN}',
                     '{"version": "7.2.0", "x": Infinity}',
                     '{"version": "7.2.0", "x": 1e999}',
                     '{"version": "0.0.0", "version": "7.2.0"}'):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    _load(text)

    def test_non_utf8_and_missing_file_are_clean_value_errors(self):
        with self.assertRaises(ValueError):
            _load(b'{"version": "\xff"}')
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                rea.load_config(Path(directory) / 'absent.json')


class SupportedNodeSpellingTests(unittest.TestCase):
    def test_canonical_spellings_keep_their_verdicts(self):
        for version in ('22.23.4', 'v24.22.1', 'v24.22.1\n', 'v26.12.1\r\n',
                        '27.0.0'):
            with self.subTest(version=version):
                self.assertTrue(rea.supported_node(version))
        for version in ('22.23.3', '24.22.0', '25.99.0', '26.12.0', 'nightly'):
            with self.subTest(version=version):
                self.assertFalse(rea.supported_node(version))

    def test_noncanonical_spellings_are_unsupported_not_crashes(self):
        for version in ('v024.022.001', '  v24.22.1', 'v24.22.1 ',
                        'v24.22.1\n\n', 'v24.22.1\x00', 'V24.22.1',
                        'v' + '9' * 5000 + '.0.0', None, 24, ['v24.22.1']):
            with self.subTest(version=repr(version)[:40]):
                self.assertFalse(rea.supported_node(version))



class ExactReaSpellingsTest(unittest.TestCase):
    def test_identity_and_version_require_exact_str(self):
        class Text(str): pass
        self.assertFalse(rea._is_identity(Text('default')))
        self.assertIsNone(rea._canonical_version(Text('24.22.1')))
        self.assertFalse(rea.supported_node(Text('v24.22.1')))
        with self.assertRaises(ValueError):
            rea.validate_config({'policy': Text('pinned')})
        self.assertTrue(rea._is_identity('default'))
        self.assertEqual(rea._canonical_version('24.22.1'), (24, 22, 1))
        self.assertTrue(rea.supported_node('v24.22.1'))

if __name__ == '__main__':
    unittest.main()
