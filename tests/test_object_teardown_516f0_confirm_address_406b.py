import importlib.util, os, sys, types, unittest
from pathlib import Path
class _Dummy: pass
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return _Dummy if name[:1].isupper() else (lambda *a, **k: None)
for _n in ("capstone", "elftools", "elftools.elf", "elftools.elf.elffile",
           "elftools.elf.relocation", "byte_progress", "fde_extents",
           "elf_index", "vaults_registry_i3925"):
    sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elftools"].elf = sys.modules["elftools.elf"]
sys.modules["elftools.elf"].elffile = sys.modules["elftools.elf.elffile"]
sys.modules["elftools.elf"].relocation = sys.modules["elftools.elf.relocation"]
sys.modules["byte_progress"].compare = lambda *a: {"relocation_qualified": True}
sys.modules["byte_progress"].load_registry = lambda *a: {"windows": []}
sys.modules["fde_extents"].eh_frame_records = lambda *a: ({}, {})
sys.modules["fde_extents"].fde_extents = lambda *a: (None, [], None)
sys.modules["elf_index"].sections = lambda *a: []
sys.modules["elf_index"].unwind_index = lambda *a: []
_prev_is_file = Path.is_file
Path.is_file = lambda self: True if self.name in ("hl-node", "byte_progress.py") else _prev_is_file(self)
import runpy as _runpy
_runpy.run_path = lambda p: {
    "compare": lambda *a: {"relocation_qualified": True},
    "destination": lambda *a: 0,
    "frame_at": lambda *a: b"",
    "attribution": lambda *a: (None, None),
    "occupied": lambda: None,
}
import tempfile as _tf
_stubf = _tf.NamedTemporaryFile("w", suffix=".py", delete=False)
_stubf.write("attribution = lambda *a: (None, None)\noccupied = lambda: None\n")
_stubf.close()
_orig_spec = importlib.util.spec_from_file_location
def _spec(name, path, *a, **k):
    if name == "json_census" or (path and not Path(path).exists()):
        return _orig_spec(name, _stubf.name, *a, **k)
    return _orig_spec(name, path, *a, **k)
importlib.util.spec_from_file_location = _spec
def load(name, src=None):
    override = os.environ.get("MODULE_PATH")
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
        return mod
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(name, root / src)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod
m = load('object_teardown_516f0_confirm_address_406b_mod', 'research/work-items/RE-001-object-teardown-516f0-115/census.py')
import contextlib,io,struct,types as _tt
class T(unittest.TestCase):
 def run_main(self,addr):
  data=bytearray(0x1418305); data[0x1418300]=0xe8
  struct.pack_into('<i',data,0x1418301,0x5d516f0-(0x1419300+5))
  m.__dict__['open']=lambda *a,**k:io.BytesIO(bytes(data))
  def fake(cmd,*a,**k):
   if cmd[0]=='objdump': return _tt.SimpleNamespace(stdout=f' {addr:x}:\te8 00\tcall 5d516f0\n')
   return _tt.SimpleNamespace(stdout='')
  m.subprocess.run=fake
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf):
   try: m.main()
   except SystemExit: pass
  return buf.getvalue()
 def test_bug(self):
  self.assertIn(': 0 sites',self.run_main(0x11419300))
 def test_ok(self):
  self.assertIn(': 1 sites',self.run_main(0x1419300))
