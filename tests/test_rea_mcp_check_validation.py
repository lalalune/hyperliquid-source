"""Validated-reader tests for the REA MCP handshake check inputs."""
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import rea_mcp_check
from rea_mcp_check import (PROTOCOL_VERSION, extract_tool_result,
                           load_expected_version, main, validate_binary_session,
                           validate_initialize, validate_native_record)

ROOT = Path(__file__).resolve().parents[1]
VERSION = '7.2.0'
SHA = 'a' * 64
STATE = {'result': {
    'server_identity': {'package': {'version': VERSION}, 'catalog': ['binary_session']},
    'open': False,
    'analysis_provider_candidates': [
        {'provider': {'id': 'native'}, 'availability': {'status': 'available'}},
        {'provider': {'id': 'ghidra'}, 'availability': {'status': 'available'}}]}}
RECORD = {'subject': {'digest': {'sha256': SHA}},
          'normalized_result': 'void entry(void) {}', 'evidence_id': 'ev-1'}


def state(**overrides):
    result = copy.deepcopy(STATE)
    result['result'].update(overrides)
    return result


class LoadExpectedVersionTests(unittest.TestCase):
    def test_live_config_version_unchanged(self):
        raw = (ROOT / 'config/rea.json').read_bytes()
        self.assertEqual(load_expected_version(ROOT / 'config/rea.json'),
                         json.loads(raw)['version'])
        self.assertEqual((ROOT / 'config/rea.json').read_bytes(), raw)

    def test_valid_variants(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'rea.json'
            for doc in ('{"version": "7.2.0"}',
                        '{"version": "7.2.0", "future": [1, true, null]}'):
                path.write_text(doc, encoding='utf-8')
                self.assertEqual(load_expected_version(path), VERSION)

    def test_malformed_configs_refused(self):
        docs = ['{"version": "0.0.1", "version": "7.2.0"}',  # duplicate: last won
                '{"version": "7.2.0", "x": NaN}',
                '{"version": "7.2.0", "x": Infinity}',
                '{"version": "7.2.0", "x": 1e999}',
                '{"version": 7.2}', '{"version": true}', '{"version": ""}',
                '{"version": "  "}', '{"version": null}', '{}', '[]',
                '"7.2.0"', 'not json', '']
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'rea.json'
            for doc in docs:
                path.write_text(doc, encoding='utf-8')
                with self.assertRaisesRegex(RuntimeError, 'config/rea.json'):
                    load_expected_version(path)
            path.write_bytes(b'{"version": "\xff"}')
            with self.assertRaises(RuntimeError):
                load_expected_version(path)
            with self.assertRaises(RuntimeError):
                load_expected_version(Path(tmp) / 'missing.json')


class ValidateInitializeTests(unittest.TestCase):
    def test_valid_unchanged(self):
        self.assertEqual(validate_initialize(
            {'protocolVersion': PROTOCOL_VERSION, 'capabilities': {}}),
            PROTOCOL_VERSION)

    def test_mistyped_refused(self):
        for bad in (None, [], 'x', {}, {'protocolVersion': None},
                    {'protocolVersion': 20250618},
                    {'protocolVersion': '2024-11-05'},
                    {'protocolVersion': PROTOCOL_VERSION + ' '}):
            with self.assertRaises(RuntimeError):
                validate_initialize(bad)


class ExtractToolResultTests(unittest.TestCase):
    def test_structured_and_text_unchanged(self):
        body = {'result': {'open': False}}
        self.assertIs(extract_tool_result(
            {'structuredContent': body}, 'binary_session'), body)
        self.assertEqual(extract_tool_result(
            {'content': [{'type': 'text', 'text': json.dumps(body)}]},
            'binary_session'), body)
        self.assertEqual(extract_tool_result(
            {'isError': False, 'structuredContent': body},
            'binary_session'), body)

    def test_mistyped_refused(self):
        bad = [None, [], 'x',
               {'isError': 'false', 'structuredContent': {}},  # truthy string
               {'isError': 0, 'structuredContent': {}},        # falsy non-bool
               {'isError': True, 'structuredContent': {}},
               {'structuredContent': []}, {'structuredContent': 'x'},
               {}, {'content': []}, {'content': 'x'},
               {'content': [{'type': 'image', 'data': 'x'}]},
               {'content': [{'type': 'text', 'text': 7}]},
               {'content': [{'type': 'text', 'text': '{"a": 1, "a": 2}'}]},
               {'content': [{'type': 'text', 'text': '{"a": NaN}'}]},
               {'content': [{'type': 'text', 'text': '{"a": 1e999}'}]},
               {'content': [{'type': 'text', 'text': '[1]'}]},
               {'content': [{'type': 'text', 'text': 'not json'}]}]
        for call in bad:
            with self.assertRaises(RuntimeError):
                extract_tool_result(call, 'binary_session')
        with self.assertRaisesRegex(RuntimeError, 'binary_session failed'):
            extract_tool_result({'isError': True}, 'binary_session')


class ValidateBinarySessionTests(unittest.TestCase):
    def test_valid_unchanged(self):
        live = state()
        identity, ghidra = validate_binary_session(live, VERSION)
        self.assertIs(identity, live['result']['server_identity'])
        self.assertIs(ghidra,
                      live['result']['analysis_provider_candidates'][1])

    def test_mistyped_refused(self):
        no_ghidra = state(analysis_provider_candidates=[
            {'provider': {'id': 'native'},
             'availability': {'status': 'available'}}])
        bad = [None, [], {}, {'result': None}, {'result': []},
               state(open=True), state(open=0), state(open=''),
               state(open=[]), state(open=None),
               state(server_identity=None),
               state(server_identity={'package': {'version': VERSION}}),
               state(server_identity={'package': {'version': '0.0.1'},
                                      'catalog': []}),
               state(server_identity={'package': {'version': 7.2},
                                      'catalog': []}),
               state(analysis_provider_candidates=None),
               state(analysis_provider_candidates=[{}]),
               state(analysis_provider_candidates=[{'provider': {'id': 7}}]),
               no_ghidra,
               state(analysis_provider_candidates=[
                   {'provider': {'id': 'ghidra'}}]),
               state(analysis_provider_candidates=[
                   {'provider': {'id': 'ghidra'},
                    'availability': {'status': ''}}]),
               state(analysis_provider_candidates=[
                   {'provider': {'id': 'ghidra'},
                    'availability': {'status': 7}}])]
        for value in bad:
            with self.assertRaises(RuntimeError):
                validate_binary_session(value, VERSION)
        missing_open = state()
        del missing_open['result']['open']
        with self.assertRaises(RuntimeError):
            validate_binary_session(missing_open, VERSION)

    def test_duplicate_provider_candidates_refused(self):
        # Two ghidra candidates with different availability used to be
        # resolved silently by record order (last one won), so the
        # --require-ghidra verdict depended on ordering alone.
        for statuses in (('unavailable', 'available'),
                         ('available', 'unavailable')):
            dup = state(analysis_provider_candidates=[
                {'provider': {'id': 'ghidra'},
                 'availability': {'status': status}} for status in statuses])
            with self.assertRaisesRegex(
                    RuntimeError, 'duplicate analysis provider'):
                validate_binary_session(dup, VERSION)
        dup_native = state(analysis_provider_candidates=[
            {'provider': {'id': 'native'},
             'availability': {'status': 'available'}},
            {'provider': {'id': 'native'},
             'availability': {'status': 'available'}},
            {'provider': {'id': 'ghidra'},
             'availability': {'status': 'available'}}])
        with self.assertRaisesRegex(
                RuntimeError, 'duplicate analysis provider'):
            validate_binary_session(dup_native, VERSION)


class ValidateNativeRecordTests(unittest.TestCase):
    def test_valid_unchanged(self):
        self.assertIs(validate_native_record(RECORD, SHA), RECORD)

    def test_mistyped_refused(self):
        bad = [None, [], {},
               {**RECORD, 'subject': None},
               {**RECORD, 'subject': {'digest': {'sha256': 'b' * 64}}},
               {**RECORD, 'subject': {'digest': {'sha256': 7}}},
               {**RECORD, 'normalized_result': ''},
               {**RECORD, 'normalized_result': '  '},
               {**RECORD, 'normalized_result': None},
               {**RECORD, 'evidence_id': 7},
               {**RECORD, 'evidence_id': ''},
               {k: v for k, v in RECORD.items() if k != 'evidence_id'}]
        for record in bad:
            with self.assertRaises(RuntimeError):
                validate_native_record(record, SHA)


class _FakeChild:
    def __init__(self):
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO()
        self.terminated = False

    def poll(self):
        return None

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


class MainTests(unittest.TestCase):
    def run_main(self, tmp, config_text, results):
        root = Path(tmp)
        (root / 'config').mkdir(parents=True, exist_ok=True)
        (root / 'config/rea.json').write_text(config_text, encoding='utf-8')
        child = _FakeChild()
        reader = mock.Mock()
        reader.receive.side_effect = lambda request_id, timeout=60: results[request_id]
        with mock.patch.object(rea_mcp_check, 'ROOT', root), \
                mock.patch.object(rea_mcp_check.subprocess, 'Popen',
                                  return_value=child) as popen, \
                mock.patch.object(rea_mcp_check, 'JsonLineReader',
                                  return_value=reader), \
                mock.patch('sys.stdout', new_callable=io.StringIO) as out:
            main([])
        return root, child, popen, out.getvalue()

    def test_happy_path_writes_report(self):
        results = {1: {'protocolVersion': PROTOCOL_VERSION},
                   2: {'structuredContent': copy.deepcopy(STATE)}}
        with tempfile.TemporaryDirectory() as tmp:
            root, child, popen, out = self.run_main(
                tmp, json.dumps({'version': VERSION}), results)
            report = json.loads(
                (root / 'work/rea-smoke/mcp-handshake.json').read_text())
            self.assertEqual(report, {
                'protocol': PROTOCOL_VERSION, 'package_version': VERSION,
                'catalog': ['binary_session'],
                'ghidra': {'status': 'available'},
                'target_open': False, 'captured_binaries_executed': False})
            self.assertIn('handshake passed', out)
            self.assertTrue(child.terminated)

    def test_malformed_config_refused_before_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'config').mkdir()
            (root / 'config/rea.json').write_text(
                '{"version": "0.0.1", "version": "7.2.0"}', encoding='utf-8')
            with mock.patch.object(rea_mcp_check, 'ROOT', root), \
                    mock.patch.object(rea_mcp_check.subprocess, 'Popen') as popen:
                with self.assertRaises(RuntimeError):
                    main([])
            popen.assert_not_called()

    def test_open_zero_state_refused_and_no_report(self):
        bad_state = state(open=0)
        results = {1: {'protocolVersion': PROTOCOL_VERSION},
                   2: {'structuredContent': bad_state}}
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, 'active target'):
                self.run_main(tmp, json.dumps({'version': VERSION}), results)
            self.assertFalse(
                (Path(tmp) / 'work/rea-smoke/mcp-handshake.json').exists())


if __name__ == '__main__':
    unittest.main()
