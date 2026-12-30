import importlib.util, os, pathlib, sys, tempfile, types, unittest
TOOL = "action_dispatch_callsite_graph_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
for _name, _attrs in (("elf_index", {"sections": lambda binary: []}),
                      ("fde_extents", {"fde_extents": lambda binary: (None, [], None)})):
    _stub = types.ModuleType(_name)
    for _key, _value in _attrs.items():
        setattr(_stub, _key, _value)
    sys.modules[_name] = _stub
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
m.build_rows = lambda binary: ([dict.fromkeys(m.FIELDS, "v")], {"ok": True})
class T(unittest.TestCase):
    def test_defect(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp)
            (out / "call-sites.tsv").write_text("sentinel\n")
            (out / "summary.json").mkdir()
            with self.assertRaises(ValueError):
                m.write_outputs(b"x", out)
            self.assertEqual((out / "call-sites.tsv").read_text(), "sentinel\n")
    def test_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "evidence"
            summary = m.write_outputs(b"x", out)
            self.assertEqual(summary, {"ok": True})
            lines = (out / "call-sites.tsv").read_text().splitlines()
            self.assertEqual(lines[0], "\t".join(m.FIELDS))
            self.assertEqual(lines[1], "\t".join(["v"] * len(m.FIELDS)))
            self.assertEqual((out / "summary.json").read_text(), '{\n  "ok": true\n}\n')
if __name__ == "__main__":
    unittest.main()
