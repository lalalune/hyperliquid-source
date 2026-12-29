import importlib.util, os, pathlib, unittest
TOOL = "re004_pdi_range115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        row = "0\t1\t0\t0\tok\t0\n"
        text = "start\tend\tbase\tindex\tresult\tvalue\n" + row * 49
        with self.assertRaisesRegex(ValueError, "duplicate"):
            m.verify_cases(text)
    def test_control(self):
        lines = ["start\tend\tbase\tindex\tresult\tvalue"]
        for i in range(49):
            result, value = m.evaluate(0, 100, 0, i)
            lines.append(f"0\t100\t0\t{i}\t{result}\t{value}")
        self.assertEqual(m.verify_cases("\n".join(lines) + "\n"), 49)

if __name__ == "__main__":
    unittest.main()
