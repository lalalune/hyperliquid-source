import unittest

import importlib.util
from pathlib import Path
_p = Path(__file__).resolve().parents[1] / "tools" / "registrar_map_115.py"
_s = importlib.util.spec_from_file_location("registrar_map_115", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)


class RegistrarMapDestroy(unittest.TestCase):
    def test_name_loaded_after_manager(self):
        # Docstring: only manager+successor load before the manager
        # call; the key string loads after it, so manager writes show.
        mem = m.Memory(); reg, _, _ = m.static_init(mem)
        node = mem.alloc(m.NODE_SIZE)
        def mgr(a, b, op):
            m.string_assign(mem, node + m.NODE_KEY, "newname")
        m.RegistrarNode(mem, node, "oldname", mgr)
        reg._set(m.MAP_BEFORE_BEGIN, node); reg._set(m.MAP_ELEMENT_COUNT, 1)
        self.assertEqual(m.map_destroy(mem, reg), [("newname", True)])

    def test_sso_value_respects_length(self):
        mem = m.Memory(); s = m.string_assign(mem, 0x2000, "hello")
        mem.put(0x2000, m.STR_LEN, 2)
        self.assertEqual(s.value(), "he")

    def test_destroy_plain(self):
        mem = m.Memory(); reg, _, _ = m.static_init(mem)
        node = mem.alloc(m.NODE_SIZE)
        m.RegistrarNode(mem, node, "plain", None)
        reg._set(m.MAP_BEFORE_BEGIN, node); reg._set(m.MAP_ELEMENT_COUNT, 1)
        self.assertEqual(m.map_destroy(mem, reg), [("plain", False)])

if __name__ == "__main__":
    unittest.main()
