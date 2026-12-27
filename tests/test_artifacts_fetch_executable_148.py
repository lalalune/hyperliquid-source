import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import hashlib, os, stat, tempfile
import artifacts
class T(unittest.TestCase):
    def fetch(self, data):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); src=root/'src.bin'; src.write_bytes(data)
            item={'path':'bin/tool','size':len(data),'sha256':hashlib.sha256(data).hexdigest(),'recovery_url':src.as_uri()}
            artifacts.fetch_one(root,item)
            return stat.S_IMODE((root/'bin/tool').stat().st_mode)
    def test_elf_stays_executable(self):
        self.assertEqual(self.fetch(b'\x7fELF'+b'x'*100),0o755)
    def test_plain_file_not_executable(self):
        self.assertEqual(self.fetch(b'hello world'),0o644)
if __name__=='__main__': unittest.main()
