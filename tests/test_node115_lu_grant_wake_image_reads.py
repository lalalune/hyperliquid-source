"""Corruption controls for the values node115_lu_grant_wake.py reads from the
image: the seven rip displacements and the .eh_frame range of the FDE."""
import hashlib
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_lu_grant_wake as subject


class ImageReadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = subject.DEFAULT_BINARY.read_bytes()

    def verify_changed(self, offset, value, message):
        bad = bytearray(self.data)
        bad[offset:offset + len(value)] = value
        bad = bytes(bad)
        start = subject.TEXT_OFF(subject.FDE_START)
        body = bad[start:start + subject.FDE_BYTES]
        with patch.object(subject, "BINARY_SHA256", hashlib.sha256(bad).hexdigest()), \
                patch.object(subject, "BODY_SHA256", hashlib.sha256(body).hexdigest()):
            with self.assertRaisesRegex(ValueError, message):
                subject.verify(bad)

    def test_changed_displacement_rejected(self):
        for end, message in [
            (0x5BB361F, "table slot changed"),
            (0x5BB3626, "table-create slot changed"),
            (0x5BB3632, "cleanup slot changed"),
            (0x5BB3639, "helper slot changed"),
            (0x5BB3B0E, "syscall slot changed"),
            (0x5BB3A9B, "memcpy slot changed"),
            (0x5BB3BB7, "free slot changed"),
        ]:
            with self.subTest(end=hex(end)):
                offset = subject.TEXT_OFF(end) - 4
                (disp,) = struct.unpack_from("<i", self.data, offset)
                self.verify_changed(offset, struct.pack("<i", disp + 8), message)

    def test_changed_fde_range_rejected(self):
        # The FDE's pc-relative begin word is unique for its own address.
        by_name, _rela = subject.parse_sections(self.data)
        (addr, offset, size, _type) = by_name[".eh_frame"]
        fields = [
            at for at in range(offset, offset + size - 8, 4)
            if struct.unpack_from("<iI", self.data, at)
            == (subject.FDE_START - (addr + at - offset), subject.FDE_BYTES)
        ]
        self.assertEqual(len(fields), 1)
        self.verify_changed(fields[0] + 4, struct.pack("<I", subject.FDE_BYTES - 1),
                            "FDE range changed")


if __name__ == "__main__":
    unittest.main()
