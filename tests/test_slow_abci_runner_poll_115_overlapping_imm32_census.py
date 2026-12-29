import importlib.util, os, pathlib, unittest
TOOL = "slow_abci_runner_poll_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_stub('artifacts', ROOT=pathlib.Path('/tmp'), check=lambda *a, **k: None, manifest_item=lambda *a, **k: {})
_stub('fde_extents', fde_extents=lambda *a, **k: (None, [], None))
_stub('freeze_snapshot_115', SHA256='x', RELATIVE='r', TARGET=pathlib.Path('/tmp/x'), direct_calls=lambda *a, **k: [], fixed=lambda *a, **k: None, frame=lambda *a, **k: 0, read_va=lambda *a, **k: b'', relative_relocations=lambda *a, **k: {}, rip_target=lambda *a, **k: 0, text=lambda data: (0x1000, data))
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        self.assertEqual(m.imm32_sites(b'\x01\x01\x01\x01\x01', 0x01010101), [0x1000, 0x1001])
    def test_control(self):
        self.assertEqual(m.imm32_sites(b'\x01\x01\x01\x01', 0x01010101), [0x1000])
        self.assertEqual(m.imm32_sites(b'\x02\x00\x00\x00', 2), [0x1000])

if __name__ == "__main__":
    unittest.main()
