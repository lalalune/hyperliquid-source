import hashlib, importlib, importlib.util, os, sys, tempfile, unittest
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
m = load('verify_packets')
def tree(digest):
    tmp = tempfile.TemporaryDirectory(); root = Path(tmp.name)
    real = root/'elsewhere'/'pkt'; real.mkdir(parents=True)
    (real/'a.txt').write_text('payload\n')
    (real/'MANIFEST.sha256').write_text(f'{digest}  a.txt\n')
    packets = root/'research'/'work-items'; packets.mkdir(parents=True)
    (packets/'pkt').symlink_to(real, target_is_directory=True)
    return tmp, root
class T(unittest.TestCase):
    def test_symlinked_packet_manifest_checked(self):
        tmp, root = tree('0'*64)
        with tmp, self.assertRaises(ValueError):
            m.verify(root)
    def test_symlinked_packet_good_digest_verifies(self):
        good = hashlib.sha256(b'payload\n').hexdigest()
        tmp, root = tree(good)
        with tmp:
            m.verify(root)
if __name__ == '__main__': unittest.main()
