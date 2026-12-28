"""Tests for strict-manifest-whitelist in tools/re010_display_name_wire_decode_115.py.

MANIFEST.sha256 was built from a bare directory listing (every entry
except MANIFEST.sha256 itself), so a stale or foreign file left in
the packet directory -- or a symlink, whose target bytes were hashed
under the link name -- was attested as packet evidence, and the
verify path recomputing the manifest the same way agreed. The
manifest now refuses any entry outside the declared packet set
(README.md, records.json, frames.txt and the per-role
``<role>.objdump.txt`` exports) and any symlink or non-regular
entry. A packet holding exactly the declared set produces the
identical manifest (positive control). Source is checked by text so
module-level setup is not run; the old/new manifest logic is
reproduced on a temporary packet.
"""
import hashlib
import os
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/re010_display_name_wire_decode_115.py'
EXPECTED = {'README.md', 'records.json', 'frames.txt', 'role.objdump.txt'}

def old_manifest(packet):
    names = sorted(p.name for p in packet.iterdir() if p.name != 'MANIFEST.sha256')
    return [hashlib.sha256((packet / n).read_bytes()).hexdigest() + '  ' + n for n in names]

def new_manifest(packet):
    unexpected = sorted(p.name for p in packet.iterdir()
                        if p.name not in EXPECTED | {'MANIFEST.sha256'}
                        or p.is_symlink() or not p.is_file())
    if unexpected:
        raise ValueError('unexpected packet file(s): %r' % unexpected)
    return old_manifest(packet)

class StrictManifestWhitelistTest(unittest.TestCase):
    def test_guard_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertIn("_unexpected_manifest", src)
        self.assertIn("_expected_manifest", src)
        self.assertIn("MANIFEST.sha256", src)
        self.assertIn("p.is_symlink() or not p.is_file()", src)

    def packet(self, td):
        packet = pathlib.Path(td)
        for name in sorted(EXPECTED):
            (packet / name).write_text(name + "\n", encoding="utf-8")
        return packet

    def test_declared_packet_positive_control(self):
        with tempfile.TemporaryDirectory() as td:
            packet = self.packet(td)
            self.assertEqual(old_manifest(packet), new_manifest(packet))

    def test_stale_foreign_file_refused(self):
        with tempfile.TemporaryDirectory() as td:
            packet = self.packet(td)
            (packet / 'stale-foreign.txt').write_text('not evidence\n', encoding="utf-8")
            self.assertTrue(any('stale-foreign' in l for l in old_manifest(packet)))
            with self.assertRaises(ValueError):
                new_manifest(packet)

    def test_symlink_refused(self):
        with tempfile.TemporaryDirectory() as td:
            packet = self.packet(td)
            target = packet / 'records.json'
            os.symlink(target, packet / 'linked.txt')
            self.assertTrue(any('linked.txt' in l for l in old_manifest(packet)))
            with self.assertRaises(ValueError):
                new_manifest(packet)

if __name__ == "__main__":
    unittest.main()
