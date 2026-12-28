import importlib.util, os, pathlib, unittest
TOOL = "registrar_map_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

def build(rewire):
    mem = m.Memory(); reg, _, _ = m.static_init(mem); addrs = []
    for name in ("a", "b"):
        a = mem.alloc(m.NODE_SIZE); addrs.append(a)
        m.RegistrarNode(mem, a, name, None)
    mem.put(addrs[0], m.NODE_NXT, addrs[1])
    if rewire:
        def mgr(*args): mem.put(addrs[1], m.NODE_NXT, addrs[0])
        mem.put(addrs[0], m.NODE_VALUE + m.FN_MANAGER, mgr)
    reg._set(m.MAP_BEFORE_BEGIN, addrs[0])
    return mem, reg, addrs
class T(unittest.TestCase):
    def test_defect_manager_rewires_to_destroyed(self):
        mem, reg, addrs = build(True)
        with self.assertRaises(ValueError):
            m.map_destroy(mem, reg)
        frees = [op for op in mem.ops if op[0] == "free" and op[2] == m.NODE_SIZE]
        self.assertEqual(sorted(op[1] for op in frees), sorted(addrs))
    def test_control(self):
        mem, reg, addrs = build(False)
        self.assertEqual([n for n, _ in m.map_destroy(mem, reg)], ["a", "b"])
if __name__ == "__main__": unittest.main()
