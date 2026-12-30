import importlib.util
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3926-consensus-placement"
spec = importlib.util.spec_from_file_location("consensus_1934", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

import hashlib
import json
import struct
import tempfile
import unittest
from unittest.mock import patch

NAMES = b"\0memcpy\0memcmp\0_Unwind_Resume\0"


def rela(addr, sym, kind):
    return struct.pack("<QQq", addr, (sym << 32) | kind, 0)


class Image:
    def __init__(self):
        dynsym = b"".join(struct.pack("<I20x", off) for off in (1, 8, 15))
        reladyn = rela(0x1000, 0, 6) + rela(0x1008, 1, 6)
        relaplt = rela(0x2000, 2, 7) + rela(0x2008, 2, 7)
        plt = bytearray(48)
        for i, slot in enumerate((0x2000, 0x2008)):
            at = 16 * (i + 1)
            plt[at:at+2] = b"\xff\x25"
            struct.pack_into("<i", plt, at + 2, slot - (0x3000 + at + 6))
        parts = [(".dynsym", 0, dynsym), (".dynstr", 0, NAMES),
                 (".rela.dyn", 0, reladyn), (".rela.plt", 0, relaplt),
                 (".plt", 0x3000, bytes(plt))]
        self.data = bytearray()
        self.secs = {}
        for name, addr, blob in parts:
            self.secs[name] = {"address": addr, "offset": len(self.data),
                               "size": len(blob)}
            self.data += blob


class ImportsExact(unittest.TestCase):
    def test_duplicate_unwind_import_refused(self):
        with self.assertRaisesRegex(ValueError, "duplicate import"):
            v.imports(Image())

    def test_negative_model_index_refused(self):
        model = {"address": "0x1000", "source_offset": 0, "bytes": 4,
                 "body_sha256": hashlib.sha256(b"abcd").hexdigest(), "fields": []}
        with tempfile.TemporaryDirectory() as d:
            packet = Path(d) / "research/work-items/P"
            packet.mkdir(parents=True)
            (packet / "records.json").write_text(json.dumps({"models": [model]}))
            (packet / "bodies.bin").write_bytes(b"abcd")
            with patch.object(v, "ROOT", Path(d)):
                with self.assertRaisesRegex(ValueError, "record index"):
                    v.compiler({"packet": "P", "index": -1, "start": 0x1000})


if __name__ == "__main__":
    unittest.main()
