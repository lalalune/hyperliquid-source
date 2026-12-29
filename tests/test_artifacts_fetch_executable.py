import hashlib
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import artifacts


class FetchExecutable(unittest.TestCase):
    def fetch_mode(self, data):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'source.bin'
            source.write_bytes(data)
            item = {
                'path': 'bin/tool',
                'size': len(data),
                'sha256': hashlib.sha256(data).hexdigest(),
                'recovery_url': source.as_uri(),
            }
            artifacts.fetch_one(root, item)
            return stat.S_IMODE((root / 'bin/tool').stat().st_mode)

    def test_recovered_elf_stays_executable(self):
        # hl-visor is recovered through a recovery_url; chmod 0o644
        # stripped the executable bit its LFS copy carries while the
        # size/SHA-256 checks still passed.
        self.assertEqual(self.fetch_mode(b'\x7fELF' + b'x' * 100), 0o755)

    def test_plain_file_is_not_executable(self):
        self.assertEqual(self.fetch_mode(b'hello world'), 0o644)


if __name__ == '__main__':
    unittest.main()
