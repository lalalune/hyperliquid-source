"""A truncated records.json window list must not verify (RE-010-node115-dispatch-agent-send-asset)."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-node115-dispatch-agent-send-asset'
sys.modules.setdefault('byte_progress', types.SimpleNamespace(compare=lambda a, b, rels: {}))
spec = importlib.util.spec_from_file_location('dispatch_agent_send_verify_0634', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class WindowCount(unittest.TestCase):
    def test_truncated_windows_rejected(self):
        src, other = b'\x90\xc3', b'\xcc\xc3'
        blob = src + other
        sha = lambda b: hashlib.sha256(b).hexdigest()
        spec_win = lambda i: dict(id=f'w{i}', variant='standard', start=0x1000 + i,
                                  end=0x1002 + i, expected_targets={})
        rec_win = dict(id='w0', start=0x1000, end=0x1002, source_offset=0, length=2,
                       source_body_sha256=sha(src), target_body_sha256=sha(src),
                       relocations=[])
        rec = dict(target_sha256=sha(b'elf'), bodies_sha256=sha(blob),
                   variants={'standard': {'cfi_ops': []},
                             'recording': {'offset': 2, 'length': 2,
                                           'relocations': [], 'cfi_ops': []}},
                   windows=[rec_win])  # one of the two WINDOWS: truncated
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / 'elf').write_bytes(b'elf')
            (td / 'bodies.bin').write_bytes(blob)
            (td / 'records.json').write_text(json.dumps(rec))
            packet.TARGET_ELF = td / 'elf'
            packet.TARGET_SHA256 = sha(b'elf')
            packet.BODIES_PATH = td / 'bodies.bin'
            packet.RECORDS_PATH = td / 'records.json'
            packet.WINDOWS = [spec_win(0), spec_win(1)]
            packet.parse_load_segments = lambda path: []
            packet.check_panic_location = lambda elf, segs, va: None
            packet.read_elf_slice = lambda elf, segs, start, end: src
            packet.extract_fde_ops = lambda *a: []
            packet.byte_progress = types.SimpleNamespace(compare=lambda a, b, rels: dict(
                relocation_qualified=a == b, non_relocation_difference_offsets=[],
                equal_non_relocation_bytes=len(a), non_relocation_bytes=len(a),
                bytes=len(a), raw_equal_bytes=len(a)))
            # Plain zip() stopped after w0 and still reported 2 windows.
            with self.assertRaises(ValueError):
                packet.verify_records()


if __name__ == '__main__':
    unittest.main()
