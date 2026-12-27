import importlib, importlib.util, os, sys, unittest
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

m = load('drain_until_quiet_51d10_115')
class T(unittest.TestCase):
    def test_quiet_object_never_reads_worker(self):
        trace = m.drain_until_quiet(m.DrainObject(0, 0), None)
        self.assertEqual((trace.calls, trace.qword_reads, trace.dword_reads), (0, 1, 1))
    def test_pending_object_still_calls_worker(self):
        obj = m.DrainObject(1, 0)
        def worker(arg):
            self.assertEqual(arg, m.CALLEE_ARG_OFFSET)
            obj.pending_qword = 0
        trace = m.drain_until_quiet(obj, worker)
        self.assertEqual(trace.calls, 1)
if __name__ == '__main__': unittest.main()
