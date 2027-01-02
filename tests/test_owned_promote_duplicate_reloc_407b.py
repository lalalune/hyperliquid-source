import importlib.util, os, sys, types, unittest
from pathlib import Path
class _Dummy:
    def __init__(self,*a,**k): pass
    def __getattr__(self,n): return _Dummy()
class _Stub(types.ModuleType):
    def __getattr__(self, name):
        return _Dummy if name[:1].isupper() else (lambda *a, **k: None)
for _n in ("capstone", "elftools", "elftools.elf", "elftools.elf.elffile",
           "elftools.elf.relocation", "byte_progress", "fde_extents",
           "elf_index", "vaults_registry_i3925", "edges"):
    sys.modules.setdefault(_n, _Stub(_n))
sys.modules["elftools"].elf = sys.modules["elftools.elf"]
sys.modules["elftools.elf"].elffile = sys.modules["elftools.elf.elffile"]
sys.modules["elftools.elf"].relocation = sys.modules["elftools.elf.relocation"]
sys.modules["edges"].SLOTS={}
sys.modules["edges"].IMPORTS={}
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
_stubf.write("class _D:\n def __getattr__(self,n): return _D()\n def __call__(self,*a,**k): return _D()\n def __iter__(self): return iter(())\nattribution = lambda *a: (None, None)\noccupied = lambda: None\ndef __getattr__(n): return _D()\n")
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
m = load('hyper407b_ownedpromote', 'research/work-items/RE-001-owned-promote-3889fa0/census.py')

class T(unittest.TestCase):
 def test_dup(self):
  import struct,types
  names={1:"bcmp",2:"memcmp",3:"memcpy",4:"memmove",5:"_Unwind_Resume"}
  rows=[{"r_offset":0x64df9f8,"r_info_type":99,"r_info_sym":1,"r_addend":0},
        {"r_offset":0x64df9f8,"r_info_type":6,"r_info_sym":1,"r_addend":0},
        {"r_offset":0x64dfb50,"r_info_type":6,"r_info_sym":2,"r_addend":0},
        {"r_offset":0x64df508,"r_info_type":6,"r_info_sym":3,"r_addend":0},
        {"r_offset":0x64df568,"r_info_type":6,"r_info_sym":4,"r_addend":0},
        {"r_offset":0x64ee178,"r_info_type":7,"r_info_sym":5,"r_addend":0}]
  class Sec:
   def __init__(s,rs): s.rs=rs
   def iter_relocations(s): return list(s.rs)
   def get_symbol(s,i): return types.SimpleNamespace(name=names[i])
  class Elf:
   def get_section_by_name(s,n): return Sec(rows if n==".rela.dyn" else [])
  m.prior=types.SimpleNamespace(SLOTS={},RESUME=0x1000,rel=lambda stub,off,va:0x64ee178-4)
  with self.assertRaises(ValueError):
   m.check_dynamic(Elf(),lambda va,n:b"\xff\x25"+b"\x00"*4)
