import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "node115_prior_corpus"):
    _m = types.ModuleType(_n)
    _m.sections = lambda *a: []
    _m.unwind_index = lambda *a: []
    _m.eh_frame_records = lambda *a: []
    _m.uleb = lambda *a: (0, 0)
    sys.modules.setdefault(_n, _m)
import ts_gate_ops_115 as mod  # noqa: E402
class T(unittest.TestCase):
    def _run(self, db):
        fac = mod.Factory(mod.Resolved(8), name="cf", low=b"")
        cf = mod.CfObj(8, 0)
        return mod.run_operation(
            "put", fac, cf, mod.Slice(b"12345678"),
            mod.Slice(b"k"), mod.Slice(b"v"), 0, db)
    def test_dispatch_raise_destroys_batch_once(self):
        destroyed = []
        orig_destroy = mod.WriteBatch.destroy
        orig_write = mod.DbStub.write
        mod.WriteBatch.destroy = lambda self: (
            destroyed.append(self), orig_destroy(self))[1]
        def boom(self, out, batch, op):
            raise RuntimeError("db boom")
        mod.DbStub.write = boom
        try:
            with self.assertRaises(RuntimeError):
                self._run(mod.DbStub())
        finally:
            mod.WriteBatch.destroy = orig_destroy
            mod.DbStub.write = orig_write
        self.assertEqual(len(destroyed), 1)
        self.assertTrue(destroyed[0].destroyed)
    def test_normal_run_destroys_once(self):
        out, batch, _db = self._run(mod.DbStub())
        self.assertTrue(out.ok())
        self.assertTrue(batch.destroyed)
if __name__ == "__main__":
    unittest.main()
