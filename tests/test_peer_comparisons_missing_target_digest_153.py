import importlib, importlib.util, os, sys, types, unittest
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
sys.modules.setdefault('byte_progress', types.SimpleNamespace(
    load_registry=lambda *a: {'windows': []}))
p = load('peer_comparisons')
DIGEST = 'a' * 64
class T(unittest.TestCase):
    def repeats(self, owner_extra, row_extra):
        owner = {'id': 'w1', 'source': {'body_sha256': DIGEST}, **owner_extra}
        row = {'start': 0x1000, 'end': 0x1010, 'source_size': 16,
               'source_body_sha256': DIGEST,
               'comparison': {'bytes': 16, 'relocation_qualified': True},
               **row_extra}
        return p.repeats_body({(0x1000, 0x1010): owner},
                              {'target_sha256': p.NODE115}, row)
    def test_missing_target_digest_on_both_sides_is_not_a_match(self):
        # None == None credited the row as repeating the owned body even
        # though neither side recorded which target body it repeats.
        self.assertFalse(self.repeats({}, {}))
    def test_recorded_matching_target_digest_still_repeats(self):
        target = {'target_body_sha256': 'b' * 64}
        self.assertTrue(self.repeats(target, target))
        self.assertFalse(self.repeats(target, {'target_body_sha256': 'c' * 64}))
if __name__ == '__main__': unittest.main()
