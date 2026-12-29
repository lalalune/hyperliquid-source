"""Tests for strict-manifest-escape in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

The MANIFEST.sha256 hash loop resolves each entry with
``os.path.normpath(os.path.join(PACKET, rel))`` and hashes whatever
that names. ``os.path.join`` discards the packet directory entirely
when ``rel`` is absolute, and a ``../../../../`` entry climbs out of
the repository, so a manifest line naming a file outside the repo
(e.g. an absolute path) is read, hashed and attested as a packet
entry whenever its digest matches. The fix refuses any entry whose
real path escapes the repository root (three levels above the packet
dir: research/work-items/<slug>); packet-local entries and the
legitimate ``../../../tools/...`` / ``../../../tests/...`` entries
resolve exactly as before (positive controls). Source is checked by
text so module-level setup is not run.
"""
import os
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'
SITES = 1


def resolve_entry(packet, rel):
    full = os.path.normpath(os.path.join(packet, rel))
    root = os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.realpath(packet))))
    if os.path.commonpath([root, os.path.realpath(full)]) != root:
        raise ValueError(
            "MANIFEST entry escapes the repository "
            "(strict-manifest-escape): %r" % (rel,))
    return full


class StrictManifestEscapeTest(unittest.TestCase):
    def test_guard_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("strict-manifest-escape"), SITES)
        self.assertIn("commonpath", src)

    def test_legit_entries_positive_controls(self):
        with tempfile.TemporaryDirectory() as td:
            packet = os.path.join(td, "research", "work-items", "RE-1")
            os.makedirs(packet)
            os.makedirs(os.path.join(td, "tools"))
            local = resolve_entry(packet, "records.json")
            self.assertEqual(local, os.path.join(packet, "records.json"))
            tool = resolve_entry(packet, "../../../tools/tool.py")
            self.assertEqual(
                os.path.realpath(tool),
                os.path.realpath(os.path.join(td, "tools", "tool.py")))

    def test_escaping_entries_refused(self):
        with tempfile.TemporaryDirectory() as td:
            packet = os.path.join(td, "research", "work-items", "RE-1")
            os.makedirs(packet)
            # absolute entry: join discards the packet dir (old code
            # hashed the outside file as a packet entry)
            with self.assertRaises(ValueError):
                resolve_entry(packet, "/etc/hostname")
            # traversal entry climbing above the repository root
            with self.assertRaises(ValueError):
                resolve_entry(packet, "../../../../etc/hostname")
            # symlink inside the packet pointing outside the repo
            os.symlink("/etc/hostname", os.path.join(packet, "link"))
            with self.assertRaises(ValueError):
                resolve_entry(packet, "link")


if __name__ == "__main__":
    unittest.main()
