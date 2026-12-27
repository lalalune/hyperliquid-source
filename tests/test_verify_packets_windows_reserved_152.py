import hashlib, tempfile, unittest
from pathlib import Path
import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
v = load('verify_packets')
class T(unittest.TestCase):
    def test_windows_unrepresentable_entries_refused(self):
        for entry in ('CON', 'con.txt', 'bin/com1.log', 'aux.txt', 'a<b.txt', 'a|b.txt'):
            with self.subTest(entry=entry):
                with self.assertRaises(ValueError):
                    v.entry_key(entry)
    def test_reserved_packet_file_not_verified(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); pkt = root/'research'/'work-items'/'pkt'
            pkt.mkdir(parents=True)
            (pkt/'CON.txt').write_bytes(b'hello')
            digest = hashlib.sha256(b'hello').hexdigest()
            (pkt/'MANIFEST.sha256').write_text(digest + '  CON.txt\n')
            with self.assertRaises(ValueError):
                v.verify(root)
    def test_normal_entry_still_verifies(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); pkt = root/'research'/'work-items'/'pkt'
            pkt.mkdir(parents=True)
            (pkt/'a.txt').write_bytes(b'hello')
            digest = hashlib.sha256(b'hello').hexdigest()
            (pkt/'MANIFEST.sha256').write_text(digest + '  a.txt\n')
            v.verify(root)
if __name__ == '__main__': unittest.main()
