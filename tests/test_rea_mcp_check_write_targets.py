"""Controls for REA MCP check write targets.

The handshake check truncates work/rea-smoke/mcp-stderr.log before it
launches the server and writes its evidence JSON in place afterwards,
so a symlinked or hardlinked output name must not redirect those
writes onto the linked file (the pinned binary included), and a
symlinked output directory must not escape the repository. Each
spelling is exercised alone so neither refusal masks the other.
"""
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import rea_mcp_check

STATE = {'structuredContent': {'result': {
    'server_identity': {'package': {'version': '7.2.0'}, 'catalog': {}},
    'open': False,
    'analysis_provider_candidates': [
        {'provider': {'id': 'ghidra'},
         'availability': {'status': 'available'}}]}}}


class _Child:
    def __init__(self):
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO()

    def poll(self):
        return 0

    def terminate(self):
        pass

    def wait(self, timeout=None):
        return 0


class _Reader:
    def __init__(self, stream):
        self.results = iter([
            {'protocolVersion': rea_mcp_check.PROTOCOL_VERSION}, STATE])

    def receive(self, request_id, timeout=60):
        return next(self.results)

    def join(self):
        pass


class ReaMcpCheckWriteTargetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'config').mkdir()
        (self.root / 'config/rea.json').write_text(
            json.dumps({'version': '7.2.0'}))
        self.work = self.root / 'work/rea-smoke'
        self.work.mkdir(parents=True)

    def run_main(self):
        with mock.patch.object(rea_mcp_check, 'ROOT', self.root), \
                mock.patch.object(rea_mcp_check.subprocess, 'Popen',
                                  lambda *a, **k: _Child()), \
                mock.patch.object(rea_mcp_check, 'JsonLineReader', _Reader):
            rea_mcp_check.main([])

    def test_symlinked_stderr_log_is_refused(self):
        outside = self.root / 'outside.txt'
        outside.write_text('pinned\n')
        (self.work / 'mcp-stderr.log').symlink_to(outside)
        with self.assertRaisesRegex(RuntimeError, 'not a plain file'):
            self.run_main()
        self.assertEqual(outside.read_text(), 'pinned\n')

    def test_hardlinked_handshake_is_refused(self):
        outside = self.root / 'outside.txt'
        outside.write_text('pinned\n')
        os.link(outside, self.work / 'mcp-handshake.json')
        with self.assertRaisesRegex(RuntimeError, 'not a plain file'):
            self.run_main()
        self.assertEqual(outside.read_text(), 'pinned\n')

    def test_output_directory_escape_is_refused(self):
        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        outside = Path(other.name)
        self.work.rmdir()
        self.work.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, 'escapes the repository'):
            self.run_main()
        self.assertEqual(list(outside.iterdir()), [])

    def test_plain_outputs_still_write(self):
        self.run_main()
        report = json.loads((self.work / 'mcp-handshake.json').read_text())
        self.assertEqual(report['package_version'], '7.2.0')
        self.assertTrue((self.work / 'mcp-stderr.log').exists())


if __name__ == '__main__':
    unittest.main()
