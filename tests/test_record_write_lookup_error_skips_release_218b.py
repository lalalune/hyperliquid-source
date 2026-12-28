import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m = load('record_write_115')
def virt(find, released):
    return {"find_a50": find, "check_a10": lambda a, b: True,
            "bucket_for": lambda s: {"rc": 0, "locked": False},
            "dispatch": lambda *a: (0, 0, b""), "insert": lambda a: bytes(16),
            "once": lambda: None, "stats": None,
            "release_a50": lambda: released.append(1)}
class T(unittest.TestCase):
    def test_lookup_error_still_releases(self):
        released = []
        def boom(_):
            raise RuntimeError('lookup io error')
        with self.assertRaises(RuntimeError):
            m.record_write(bytearray(16), {"width": 8, "a10_capacity": 64},
                           b'k', 1, b'', None, virt(boom, released))
        self.assertEqual(released, [1])
    def test_ok_not_found_releases_once(self):
        released = []
        status, events = m.record_write(
            bytearray(16), {"width": 8, "a10_capacity": 64}, b'k', 1, b'',
            None, virt(lambda _: None, released))
        self.assertEqual(status, 'not_found')
        self.assertEqual(released, [1])
        self.assertEqual(events.count('release_a50'), 1)
