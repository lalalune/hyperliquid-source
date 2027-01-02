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
m = load('hyper407b_rvalueconcat', 'research/work-items/RE-001-rvalue-string-concat-5ab60-115/census.py')

class T(unittest.TestCase):
 def test_dup_site(self):
  import struct,tempfile,os,types,io,contextlib
  seg_off,base,size=0x1000,0x10000,0x100
  data=bytearray(seg_off+size);t=m.TARGETS[0];va=base
  data[seg_off]=0xE8;struct.pack_into("<i",data,seg_off+1,t-va-5)
  fd,p=tempfile.mkstemp();os.write(fd,bytes(data));os.close(fd)
  m.BIN=p;m.EXEC=[(seg_off,base,size),(seg_off,base,size)]
  m.EXPECTED={t:[(va,"call")]};m.EXPECTED_RELOCS={t:[]}
  def run(cmd,capture_output=True,text=True):
   if cmd[0]=="objdump":
    return types.SimpleNamespace(stdout="%x: e8 call %x\n"%(va,t))
   return types.SimpleNamespace(stdout="")
  m.subprocess=types.SimpleNamespace(run=run)
  buf=io.StringIO()
  with contextlib.redirect_stdout(buf): m.main()
  self.assertIn("CENSUS OK",buf.getvalue())
