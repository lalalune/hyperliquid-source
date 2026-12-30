"""Frames on the REA stdio pipe are UTF-8 JSON lines (#115 REA transport)."""
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from mcp_stdio import JsonLineReader


def receive(line):
    return JsonLineReader(io.BytesIO(line)).receive(1, timeout=5)


class FrameEncodingTests(unittest.TestCase):
    def test_utf8_frame_is_accepted(self):
        self.assertEqual(
            receive(b'{"jsonrpc":"2.0","id":1,"result":"ok"}\n'), 'ok')

    def test_bom_prefixed_frame_is_refused(self):
        # json.loads(bytes) strips a UTF-8 BOM; the pipe carries plain
        # UTF-8 JSON lines, so a BOM is not a frame spelling.
        with self.assertRaises(RuntimeError):
            receive(b'\xef\xbb\xbf{"jsonrpc":"2.0","id":1,"result":"ok"}\n')

    def test_utf16_frame_is_refused(self):
        # json.loads(bytes) sniffs UTF-16/32 from the null pattern; a
        # UTF-16BE frame still ends in a lone 0x0a, so readline delivers
        # it whole and it was accepted as a response.
        frame = '{"jsonrpc":"2.0","id":1,"result":"ok"}\n'.encode('utf-16-be')
        with self.assertRaises(RuntimeError):
            receive(frame)

    def test_deeply_nested_frame_is_an_invalid_frame(self):
        # Every malformed shape is a RuntimeError; nesting past the JSON
        # decoder's recursion limit leaked a raw RecursionError.
        frame = b'{"id":1,"result":' + b'[' * 20000 + b']' * 20000 + b'}\n'
        # RecursionError subclasses RuntimeError, so pin the message.
        with self.assertRaisesRegex(RuntimeError, 'invalid JSON frame'):
            receive(frame)


if __name__ == '__main__':
    unittest.main()
