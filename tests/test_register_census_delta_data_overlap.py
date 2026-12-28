import sys, unittest
import json, tempfile, types
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
_stub = types.ModuleType("byte_windows_io")
def _load(root, relative, what, windows_required, allow_shards=False):
    path = Path(root) / relative
    registry = json.loads(path.read_text())
    return path, registry, registry.get("windows", [])
_stub._load_registry_file = _load
_stub._shard_paths = lambda index: index.get("shards", [])
_stub._unique_object = lambda pairs: dict(pairs)
sys.modules.setdefault("byte_windows_io", _stub)
import importlib.util as _ilu
_spec = _ilu.spec_from_file_location(
    "register_census_delta_under_test",
    Path(__file__).resolve().parent.parent / "tools" / "register_census_delta.py")
mod = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(mod)
class Run682(unittest.TestCase):
    def _run(self, start, end):
        tmp = Path(tempfile.mkdtemp())
        packet = tmp / "research" / "work-items" / "pkt"
        packet.mkdir(parents=True)
        (packet / "census.py").write_text(
            "WINDOW_PREFIX = 'node115-pkt-'\n"
            "def build_delta(records, bodies_sha, census_sha):\n"
            "    return {'windows': [{'id': 'node115-pkt-a',"
            " 'target': 'node115', 'start': %d, 'end': %d}],"
            " 'evidence_sha256': {}}\n" % (start, end))
        (packet / "census.json").write_text('{"records": []}')
        (packet / "bodies.bin").write_bytes(b"x")
        registry = {"windows": [], "evidence_sha256": {},
                    "data_windows": [{"id": "data-a", "target": "node115",
                                      "address": 0x1000, "size": 0x100}]}
        reg_path = tmp / "research" / "byte-windows.json"
        reg_path.write_text(json.dumps(registry))
        mod.ROOT = tmp
        return packet, reg_path
    def test_data_overlap_refuses(self):
        packet, reg_path = self._run(0x1080, 0x1100)
        before = reg_path.read_text()
        with self.assertRaises(SystemExit):
            mod.register(packet)
        self.assertEqual(reg_path.read_text(), before)
    def test_disjoint_control(self):
        packet, reg_path = self._run(0x2000, 0x2100)
        mod.register(packet)
        windows = json.loads(reg_path.read_text())["windows"]
        self.assertEqual([w["id"] for w in windows], ["node115-pkt-a"])
if __name__ == "__main__":
    unittest.main()
