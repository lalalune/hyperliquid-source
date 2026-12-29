"""Validated-reader tests for the REA smoke config and evidence inputs."""
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import rea_smoke
from rea_smoke import load_config, main, parse_evidence, validate_config, validate_evidence

ROOT = Path(__file__).resolve().parents[1]
CONFIG = {'version': '7.2.0', 'targets': {'115': 'artifacts/node/115/hl-node'}}
DATA = b'x'
EXPECTED = {'path': 'artifacts/node/115/hl-node', 'size': 1,
            'sha256': hashlib.sha256(DATA).hexdigest()}
EVIDENCE = {'operation': 'inspect_rust_binary', 'evidence_id': 'ev-1',
            'normalized_result': {'artifact': {
                'sha256': EXPECTED['sha256'], 'bytes': 1}}}


def config(**overrides):
    result = copy.deepcopy(CONFIG)
    result.update(overrides)
    return result


def evidence(**overrides):
    result = copy.deepcopy(EVIDENCE)
    result.update(overrides)
    return result


class ValidateConfigTests(unittest.TestCase):
    def test_live_config_passes_unchanged_and_reserializes_identically(self):
        raw = (ROOT / 'config/rea.json').read_text(encoding='utf-8')
        parsed = json.loads(raw)
        self.assertIs(validate_config(parsed), parsed)
        self.assertEqual(json.dumps(parsed, indent=2) + '\n', raw)
        self.assertEqual(load_config(ROOT / 'config/rea.json'), parsed)

    def test_valid_variants(self):
        validate_config(config())
        validate_config(config(targets={'115': 'a/b', 'visor': 'c/d'},
                               package='rea-agents', provider='ghidra',
                               preferred_node='24.22.1', default_target='115',
                               policy='static only', future_field={'any': [1, True, None]},
                               profiles={'native-smoke': {
                                   'disabled_analyzers': ['Decompiler'],
                                   'coverage': 'setup only'}}))

    def test_mistyped_configs_refused(self):
        bad = [
            [], '7.2.0', None, {},
            config(version=None), config(version=7.2), config(version=''),
            config(version=True),
            config(targets=None), config(targets=[]), config(targets={}),
            config(targets={'visor': 'artifacts/visor/captured/hl-visor'}),
            config(targets={'115': None}), config(targets={'115': 115}),
            config(targets={'115': ''}), config(targets={'115': '/etc/passwd'}),
            config(targets={'115': '../outside'}),
            config(targets={'115': 'artifacts/../../outside'}),
            config(targets={'115': 'C:\\outside'}),
            config(targets={'': 'artifacts/node/115/hl-node'}),
            config(package=1), config(provider=None),
            config(preferred_node=24), config(default_target=115),
            config(policy=['static']),
            config(profiles=[]), config(profiles={'p': 'x'}),
            config(profiles={'p': {'disabled_analyzers': 'Decompiler'}}),
            config(profiles={'p': {'disabled_analyzers': [1]}}),
            config(profiles={'p': {'coverage': 1}}),
        ]
        for candidate in bad:
            with self.subTest(candidate=candidate):
                with self.assertRaisesRegex(ValueError, 'Invalid config/rea.json'):
                    validate_config(candidate)

    def test_strict_document_reading(self):
        documents = [
            '{"version": "0.0.0", "version": "7.2.0", "targets": {"115": "a/b"}}',
            '{"version": "7.2.0", "targets": {"115": "a/b"}, "x": NaN}',
            '{"version": "7.2.0", "targets": {"115": "a/b"}, "x": Infinity}',
            '{"version": "7.2.0", "targets": {"115": "a/b"}, "x": -Infinity}',
            '{"version": "7.2.0", "targets": {"115": "a/b"}, "x": 1e999}',
            '{"version": ', '', 'not json',
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'rea.json'
            for document in documents:
                with self.subTest(document=document):
                    path.write_text(document, encoding='utf-8')
                    with self.assertRaisesRegex(ValueError, 'Invalid config/rea.json'):
                        load_config(path)
            path.write_bytes(b'\xff\xfe{}')
            with self.assertRaisesRegex(ValueError, 'Invalid config/rea.json'):
                load_config(path)
            with self.assertRaisesRegex(ValueError, 'Invalid config/rea.json'):
                load_config(Path(tmp) / 'missing.json')


class ValidateEvidenceTests(unittest.TestCase):
    def test_valid_evidence_passes_unchanged(self):
        parsed = evidence()
        self.assertIs(validate_evidence(parsed, EXPECTED), parsed)
        self.assertEqual(parse_evidence(json.dumps(EVIDENCE), EXPECTED), EVIDENCE)

    def test_mistyped_evidence_refused(self):
        artifact = EVIDENCE['normalized_result']['artifact']
        bad = [
            [], 'evidence', None, {},
            evidence(operation='other'), evidence(operation=None),
            evidence(evidence_id=''), evidence(evidence_id=1),
            evidence(evidence_id=None),
            evidence(normalized_result=None),
            evidence(normalized_result={}),
            evidence(normalized_result={'artifact': None}),
            evidence(normalized_result={'artifact': {**artifact, 'bytes': True}}),
            evidence(normalized_result={'artifact': {**artifact, 'bytes': 1.0}}),
            evidence(normalized_result={'artifact': {**artifact, 'bytes': '1'}}),
            evidence(normalized_result={'artifact': {**artifact, 'bytes': 2}}),
            evidence(normalized_result={'artifact': {**artifact, 'sha256': '0' * 64}}),
            evidence(normalized_result={'artifact': {'bytes': 1}}),
            evidence(normalized_result={'artifact': {'sha256': EXPECTED['sha256']}}),
        ]
        for candidate in bad:
            with self.subTest(candidate=candidate):
                with self.assertRaises(ValueError):
                    validate_evidence(candidate, EXPECTED)

    def test_strict_evidence_document_reading(self):
        for document in ('{"operation": "inspect_rust_binary", "x": NaN}',
                         '{"operation": "a", "operation": "inspect_rust_binary"}',
                         '{"operation": ', ''):
            with self.subTest(document=document):
                with self.assertRaisesRegex(ValueError, 'Invalid REA evidence'):
                    parse_evidence(document, EXPECTED)


class MainTests(unittest.TestCase):
    def stage(self, tmp, config_document):
        root = Path(tmp)
        (root / 'config').mkdir()
        (root / 'config/rea.json').write_text(config_document, encoding='utf-8')
        return root

    def test_main_verifies_and_writes_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.stage(tmp, json.dumps(CONFIG))
            outputs = iter(['7.2.0\n', json.dumps(EVIDENCE)])
            with mock.patch.object(rea_smoke.subprocess, 'check_output',
                                   side_effect=lambda *a, **k: next(outputs)), \
                    mock.patch.object(rea_smoke, 'load_manifest',
                                      return_value={'files': [EXPECTED]}), \
                    mock.patch.object(rea_smoke, 'check'), \
                    mock.patch('sys.stdout', new_callable=io.StringIO) as stdout:
                main(root)
            written = root / 'work/rea-smoke/node-115-rust.json'
            self.assertEqual(json.loads(written.read_text(encoding='utf-8')), EVIDENCE)
            self.assertIn('REA 7.2.0: #115 static input verified (ev-1)',
                          stdout.getvalue())

    def test_main_refuses_malformed_config_before_launching_rea(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.stage(tmp, '{"version": "7.2.0", "version": "0.0.0",'
                                   ' "targets": {"115": "a/b"}}')
            with mock.patch.object(rea_smoke.subprocess, 'check_output') as run:
                with self.assertRaisesRegex(SystemExit, 'Invalid config/rea.json'):
                    main(root)
            run.assert_not_called()

    def test_main_refuses_symlinked_evidence_output(self):
        # A pre-planted symlink at the evidence path would make the
        # write truncate its target outside work/rea-smoke; refuse
        # before launching REA and leave the target untouched.
        with tempfile.TemporaryDirectory() as tmp:
            root = self.stage(tmp, json.dumps(CONFIG))
            victim = Path(tmp) / 'victim.json'
            victim.write_text('ORIGINAL', encoding='utf-8')
            out = root / 'work/rea-smoke'
            out.mkdir(parents=True)
            (out / 'node-115-rust.json').symlink_to(victim)
            with mock.patch.object(rea_smoke.subprocess, 'check_output') as run:
                with self.assertRaisesRegex(SystemExit,
                                            'evidence output file'):
                    main(root)
            run.assert_not_called()
            self.assertEqual(victim.read_text(encoding='utf-8'), 'ORIGINAL')

    def test_main_refuses_bool_byte_evidence(self):
        bad = evidence()
        bad['normalized_result']['artifact']['bytes'] = True
        with tempfile.TemporaryDirectory() as tmp:
            root = self.stage(tmp, json.dumps(CONFIG))
            outputs = iter(['7.2.0\n', json.dumps(bad)])
            with mock.patch.object(rea_smoke.subprocess, 'check_output',
                                   side_effect=lambda *a, **k: next(outputs)), \
                    mock.patch.object(rea_smoke, 'load_manifest',
                                      return_value={'files': [EXPECTED]}), \
                    mock.patch.object(rea_smoke, 'check'):
                with self.assertRaisesRegex(SystemExit, 'different artifact'):
                    main(root)
            self.assertFalse((root / 'work/rea-smoke/node-115-rust.json').exists())


if __name__ == '__main__':
    unittest.main()
