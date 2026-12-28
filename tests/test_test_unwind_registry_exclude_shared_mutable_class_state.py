import importlib.util, os, pathlib, sys, types, unittest
TOOL = "test_unwind_registry_exclude"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec)
_cmp = types.ModuleType("unwind_compare_115")
_cmp.FIELDS = ["cfa", "lsda"]
sys.modules["unwind_compare_115"] = _cmp
_reg = types.ModuleType("unwind_registry")
_reg.BULK_RESULTS = "bulk/results.tsv"
_reg.import_ledgers = lambda target, root, exclude=None: {} if exclude else {0x1000: {"lsda": None}}
sys.modules["unwind_registry"] = _reg
_spec.loader.exec_module(m)


class TestUnwindRegistryExclude(unittest.TestCase):
    def test_target_fdes_not_shared_between_instances(self):
        first, second = m.Target(), m.Target()
        first.fdes.pop(0x1000)
        self.assertIn(0x1000, second.fdes)

    def test_well_formed_exclude_case_passes(self):
        m.Exclude("test_bulk_ledger_can_be_excluded").test_bulk_ledger_can_be_excluded()


if __name__ == "__main__":
    unittest.main()
