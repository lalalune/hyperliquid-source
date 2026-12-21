"""Exact-type tests for the REA smoke config/evidence validators."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from rea_smoke import load_config, parse_evidence, validate_config, validate_evidence

CONFIG = {'version': '7.2.0', 'targets': {'115': 'artifacts/node/115/hl-node'}}
EXPECTED = {'path': 'artifacts/node/115/hl-node', 'size': 1,
            'sha256': hashlib.sha256(b'x').hexdigest()}
EVIDENCE = {'operation': 'inspect_rust_binary', 'evidence_id': 'ev-1',
            'normalized_result': {'artifact': {
                'sha256': EXPECTED['sha256'], 'bytes': 1}}}


class _Str(str):
    pass


class _Dict(dict):
    pass


class _List(list):
    pass


def config(**overrides):
    result = copy.deepcopy(CONFIG)
    result.update(overrides)
    return result


def evidence(**overrides):
    result = copy.deepcopy(EVIDENCE)
    result.update(overrides)
    return result


class ExactConfigTests(unittest.TestCase):
    def test_exact_config_passes_unchanged(self):
        candidate = config(profiles={'p': {'disabled_analyzers': ['A'],
                                           'coverage': 'setup'}})
        self.assertIs(validate_config(candidate), candidate)

    def test_subclass_spellings_refused(self):
        bad = [
            _Dict(CONFIG),
            config(version=_Str('7.2.0')),
            config(targets=_Dict(CONFIG['targets'])),
            config(targets={'115': _Str('artifacts/node/115/hl-node')}),
            # A non-string release key is not a JSON object key.
            config(targets={115: 'a/b', '115': 'artifacts/node/115/hl-node'}),
            config(package=_Str('rea-agents')),
            config(profiles=_Dict()),
            config(profiles={'p': _Dict()}),
            config(profiles={_Str('p'): {}}),
            config(profiles={'p': {'disabled_analyzers': _List(['A'])}}),
            config(profiles={'p': {'disabled_analyzers': [_Str('A')]}}),
            config(profiles={'p': {'coverage': _Str('setup')}}),
            {**CONFIG, 1: 'x'},
        ]
        for candidate in bad:
            with self.subTest(candidate=candidate):
                with self.assertRaisesRegex(ValueError, 'Invalid config/rea.json'):
                    validate_config(candidate)

    def test_load_config_accepts_exact_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'rea.json'
            target.write_text(json.dumps(CONFIG), encoding='utf-8')
            self.assertEqual(load_config(target), CONFIG)
            self.assertEqual(load_config(str(target)), CONFIG)

    def test_load_config_refuses_non_path(self):
        for candidate in (None, 1, b'config/rea.json', _Str('config/rea.json')):
            with self.subTest(candidate=candidate):
                with self.assertRaisesRegex(ValueError, 'Invalid config/rea.json'):
                    load_config(candidate)


class ExactEvidenceTests(unittest.TestCase):
    def test_exact_evidence_passes_unchanged(self):
        candidate = evidence()
        self.assertIs(validate_evidence(candidate, EXPECTED), candidate)
        self.assertEqual(parse_evidence(json.dumps(EVIDENCE), EXPECTED), EVIDENCE)

    def test_subclass_spellings_refused(self):
        artifact = EVIDENCE['normalized_result']['artifact']
        bad = [
            _Dict(EVIDENCE),
            evidence(operation=_Str('inspect_rust_binary')),
            evidence(evidence_id=_Str('ev-1')),
            evidence(normalized_result=_Dict(EVIDENCE['normalized_result'])),
            evidence(normalized_result={'artifact': _Dict(artifact)}),
            evidence(normalized_result={'artifact': {
                **artifact, 'sha256': _Str(EXPECTED['sha256'])}}),
        ]
        for candidate in bad:
            with self.subTest(candidate=candidate):
                with self.assertRaises(ValueError):
                    validate_evidence(candidate, EXPECTED)

    def test_expected_record_exact_types(self):
        # True == 1 and 1.0 == 1: a bool/float expected size must not
        # attest the 1-byte artifact, and a missing field is a clean
        # ValueError rather than a raw KeyError.
        for expected in (_Dict(EXPECTED),
                         {**EXPECTED, 'size': True},
                         {**EXPECTED, 'size': 1.0},
                         {**EXPECTED, 'sha256': _Str(EXPECTED['sha256'])},
                         {'size': 1},
                         {'sha256': EXPECTED['sha256']},
                         None):
            with self.subTest(expected=expected):
                with self.assertRaisesRegex(ValueError, 'different artifact'):
                    validate_evidence(evidence(), expected)

    def test_parse_evidence_refuses_non_text(self):
        document = json.dumps(EVIDENCE)
        for candidate in (document.encode(), bytearray(document.encode()),
                          _Str(document), None):
            with self.subTest(candidate=type(candidate)):
                with self.assertRaisesRegex(ValueError, 'Invalid REA evidence'):
                    parse_evidence(candidate, EXPECTED)


if __name__ == '__main__':
    unittest.main()
