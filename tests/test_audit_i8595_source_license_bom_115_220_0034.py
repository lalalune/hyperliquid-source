import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_main_test():
    spec = importlib.util.spec_from_file_location(
        'audit_i8595_source_license_bom_115',
        REPO_ROOT / 'tests/test_audit_i8595_source_license_bom_115.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


main_test = _load_main_test()


class TestManifestExactEntries2200034(unittest.TestCase):
    def setUp(self):
        self.check = getattr(main_test, 'check_packet_manifest', None)
        if self.check is None:
            self.fail(
                'check_packet_manifest is missing: the manifest check does '
                'not yet require the exact sorted entry list')

    def _packet(self, folder, names):
        packet = Path(folder) / 'packet'
        packet.mkdir()
        digests = {}
        for name in names:
            data = f'contents of {name}'.encode()
            (packet / name).write_bytes(data)
            digests[name] = hashlib.sha256(data).hexdigest()
        return packet, digests

    def _write_manifest(self, packet, lines):
        (packet / 'MANIFEST.sha256').write_text(
            ''.join(f'{line}\n' for line in lines), encoding='utf-8')

    def test_duplicated_manifest_entry_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            packet, digests = self._packet(folder, ['a.txt', 'b.txt'])
            lines = [f'{digests[name]}  {name}' for name in ('a.txt', 'b.txt')]
            lines.append(lines[0])
            self._write_manifest(packet, lines)
            self.assertNotEqual(
                self.check(packet), [],
                'a duplicated manifest entry was accepted')

    def test_dropped_manifest_entry_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            packet, digests = self._packet(folder, ['a.txt', 'b.txt'])
            self._write_manifest(packet, [f'{digests["a.txt"]}  a.txt'])
            self.assertNotEqual(
                self.check(packet), [],
                'a manifest missing an entry was accepted')

    def test_wellformed_manifest_still_passes(self):
        with tempfile.TemporaryDirectory() as folder:
            packet, digests = self._packet(folder, ['a.txt', 'b.txt'])
            lines = [f'{digests[name]}  {name}' for name in ('b.txt', 'a.txt')]
            self._write_manifest(packet, lines)
            self.assertEqual(self.check(packet), [])

    def test_digest_mismatch_is_still_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            packet, digests = self._packet(folder, ['a.txt', 'b.txt'])
            lines = [f'{digests[name]}  {name}' for name in ('a.txt', 'b.txt')]
            lines[0] = f'{"0" * 64}  a.txt'
            self._write_manifest(packet, lines)
            self.assertNotEqual(
                self.check(packet), [],
                'a digest mismatch was accepted')


if __name__ == '__main__':
    unittest.main()
