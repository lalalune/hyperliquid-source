"""Validated-frame tests for the REA stdio reader, over real pipes."""
import io
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from mcp_stdio import JsonLineReader


def receive(raw, request_id=1):
    reader = JsonLineReader(io.BytesIO(raw))
    try:
        return reader.receive(request_id, 5)
    finally:
        reader.join()


class ValidatedFrameTests(unittest.TestCase):
    def test_valid_frames_unchanged(self):
        raw = (b'{"jsonrpc":"2.0","method":"notice"}\n'
               b'{"jsonrpc":"2.0","id":9,"result":"ignored"}\n'
               b'{"jsonrpc":"2.0","id":1,"result":{"nested":[1,true,null,"x"]}}\n')
        self.assertEqual(receive(raw), {'nested': [1, True, None, 'x']})
        self.assertEqual(receive(b'{"id":1,"result":null}\n'), None)
        self.assertEqual(receive(b'{"id":1,"result":1e308}\n'), 1e308)

    def test_duplicate_keys_refused_at_any_depth(self):
        for raw in (b'{"id":999,"id":1,"result":"shadowed"}\n',
                    b'{"id":1,"result":"first","result":"second"}\n',
                    b'{"id":1,"result":{"version":"a","version":"b"}}\n'):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(RuntimeError, 'duplicate key'):
                    receive(raw)

    def test_both_result_and_error_refused(self):
        for raw in (b'{"id":1,"result":"ok","error":{"code":-1}}\n',
                    b'{"id":1,"result":"ok","error":null}\n'):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(RuntimeError, 'both result and error'):
                    receive(raw)

    def test_non_json_constants_refused(self):
        for raw in (b'{"id":1,"result":NaN}\n',
                    b'{"id":1,"result":Infinity}\n',
                    b'{"id":1,"result":[-Infinity]}\n',
                    # Overflowing JSON numbers decode to inf/-inf
                    # unless the float reader refuses them too.
                    b'{"id":1,"result":1e999}\n',
                    b'{"id":1,"result":[-1e999]}\n'):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(RuntimeError, 'invalid JSON frame'):
                    receive(raw)

    def test_malformed_frames_are_runtime_errors(self):
        for raw in (b'not json\n', b'\n', b'{"id":1,"result":"\xff"}\n'):
            with self.subTest(raw=raw):
                with self.assertRaisesRegex(RuntimeError, 'invalid JSON frame'):
                    receive(raw)

    def test_server_request_with_colliding_id_is_not_the_response(self):
        raw = (b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
               b'{"jsonrpc":"2.0","id":1,"result":"ready"}\n')
        self.assertEqual(receive(raw), 'ready')

    def test_unsupported_jsonrpc_version_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'unsupported jsonrpc'):
            receive(b'{"jsonrpc":"1.0","id":1,"result":"ready"}\n')

    def test_real_pipe_duplicate_id_frame_refused(self):
        child = subprocess.Popen(
            [sys.executable, '-u', '-c',
             "import sys;sys.stdout.buffer.write("
             "b'{\\\"id\\\":999,\\\"id\\\":1,\\\"result\\\":\\\"shadowed\\\"}\\n')"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        reader = JsonLineReader(child.stdout)
        try:
            with self.assertRaisesRegex(RuntimeError, 'duplicate key'):
                reader.receive(1, 5)
        finally:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=10)
            reader.join()
            child.stdout.close()
            child.stdin.close()


if __name__ == '__main__':
    unittest.main()
